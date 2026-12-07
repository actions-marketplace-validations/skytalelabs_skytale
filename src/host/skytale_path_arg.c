#include "skytale_path_arg.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "json_scan.h"
#include "json_walk.h"
#include "mcp_tool_args.h"
#include "skytale_search_mode.h"

typedef enum { READ_OK, READ_MISSING, READ_NOT_REGULAR, READ_TOO_LARGE, READ_UNREADABLE } ReadStatus;

#define PATH_ARG_READ_CHUNK_BYTES 8192

/* O_NONBLOCK so a fifo cannot hang the open. The mode is checked on the
 * descriptor, so it describes the file opened; a failed fstat reads as not regular. */
static ReadStatus read_whole(const char *path, Strbuf *sb) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? READ_MISSING : READ_UNREADABLE;
    struct stat st;
    memset(&st, 0, sizeof(st));
    (void)fstat(fd, &st);
    ReadStatus rs = READ_OK;
    if (!S_ISREG(st.st_mode)) rs = READ_NOT_REGULAR;
    else if ((unsigned long long)st.st_size > SKYTALE_PATH_ARG_MAX) rs = READ_TOO_LARGE;
    char chunk[PATH_ARG_READ_CHUNK_BYTES];
    ssize_t got = 0;
    while (rs == READ_OK && (got = read(fd, chunk, sizeof(chunk))) > 0) sb_add(sb, chunk, (size_t)got);
    if (rs == READ_OK && got < 0) rs = READ_UNREADABLE;
    (void)close(fd);
    return rs;
}

static const char *read_reason(ReadStatus rs) {
    switch (rs) {
    case READ_MISSING: return "no such file";
    case READ_NOT_REGULAR: return "not a regular file";
    case READ_TOO_LARGE: return "larger than 64 MiB";
    default: return "cannot be read";
    }
}

static void refuse(Strbuf *out, JsonRpcId id, const char *path, ReadStatus rs,
                   const char *remedy) {
    Strbuf msg;
    sb_init(&msg);
    sb_adds(&msg, "Error: cannot read path ");
    sb_adds(&msg, path);
    sb_adds(&msg, ": ");
    sb_adds(&msg, read_reason(rs));
    sb_adds(&msg, ". ");
    sb_adds(&msg, remedy);
    mcp_tool_text(out, id, sb_cstr(&msg));
    sb_free(&msg);
}

static const char *last_component(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* One argument the host reads a file for: the path argument that named
 * it, the argument its contents are passed as, and the remedy a refusal
 * closes with. */
typedef struct {
    const char *path_arg, *arg, *remedy;
    JsonStr path;
    Strbuf text;
} Inlined;

static const char MANIFEST_REMEDY[] = "Give the path of a manifest file on this machine, "
                                      "or pass its contents as 'dependencies'.";
static const char SOURCE_REMEDY[] = "Give the path of a source file on this machine, "
                                    "or pass its contents as 'code'.";

/* The files this call names, in the order the rewrite emits them. 'code'
 * and 'diff' supersede 'code_file', so a call carrying either leaves its
 * source file unread. */
static size_t plan(const JsonRpcReq *req, Inlined *args) {
    size_t n = 0;
    if (req->param_dependencies_file.len) {
        args[n].path_arg = "dependencies_file";
        args[n].arg = "dependencies";
        args[n].remedy = MANIFEST_REMEDY;
        args[n++].path = req->param_dependencies_file;
    }
    if (req->param_code_file.len && !req->param_code.len && !req->param_diff.len) {
        args[n].path_arg = "code_file";
        args[n].arg = "code";
        args[n].remedy = SOURCE_REMEDY;
        args[n++].path = req->param_code_file;
    }
    for (size_t i = 0; i < n; i++) sb_init(&args[i].text);
    return n;
}

/* Every named file read, or 0 with the first refusal answered in `out`. */
static int read_planned(Inlined *args, size_t n, JsonRpcId id, Strbuf *out) {
    for (size_t i = 0; i < n; i++) {
        char *path = json_str_dup(args[i].path);
        ReadStatus rs = read_whole(path, &args[i].text);
        if (rs != READ_OK) refuse(out, id, path, rs, args[i].remedy);
        free(path);
        if (rs != READ_OK) return 0;
    }
    return 1;
}

/* The arguments the rewrite replaces: each inlined argument and the path
 * argument that named its file. */
static int replaced(JsonStr key, const Inlined *args, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (json_str_eq(key, args[i].arg) || json_str_eq(key, args[i].path_arg)) return 1;
    return 0;
}

/* The call again, with every path argument and the argument it fills
 * replaced by the file's contents. 0 when the line does not have the
 * shape json_parse_rpc already accepted. */
static int rebuild(JsonStr doc, const JsonRpcReq *req, const char *filename,
                   const Inlined *args, size_t n, Strbuf *call) {
    JsonStr params, name, members, key, val;
    if (!json_walk_find(doc, "params", &params) || !json_walk_find(params, "name", &name) ||
        !json_walk_find(params, "arguments", &members))
        return 0;
    JsonWalk w = json_walk(members);
    if (!json_walk_open(&w, '{')) return 0;
    sb_adds(call, "{\"jsonrpc\":\"2.0\",\"id\":");
    rpc_id_emit(call, req->id);
    sb_adds(call, ",\"method\":\"tools/call\",\"params\":{\"name\":");
    sb_add(call, name.ptr, name.len);
    sb_adds(call, ",\"arguments\":{");
    for (size_t i = 0; i < n; i++) {
        if (i) sb_addc(call, ',');
        sb_addc(call, '"');
        sb_adds(call, args[i].arg);
        sb_adds(call, "\":");
        json_emit_str(call, args[i].text.buf ? args[i].text.buf : "", args[i].text.len);
    }
    if (filename) {
        sb_adds(call, ",\"filename\":");
        json_emit_cstr(call, filename);
    }
    while (json_walk_member(&w, &key, &val) == JSON_WALK_ITEM) {
        if (replaced(key, args, n)) continue;
        sb_adds(call, ",\"");
        sb_add(call, key.ptr, key.len);
        sb_adds(call, "\":");
        sb_add(call, val.ptr, val.len);
    }
    sb_adds(call, "}}}");
    return 1;
}

/* The path whose last component stands in for an absent 'filename': a code
 * search's source file, else the manifest. Heap, caller frees. */
static char *filename_path(const JsonRpcReq *req) {
    if (req->param_filename.len) return NULL;
    JsonStr p = skytale_search_mode(req) == SKYTALE_SEARCH_CODE ? req->param_code_file
                                                        : req->param_dependencies_file;
    return p.len ? json_str_dup(p) : NULL;
}

SkytalePathArg skytale_path_arg_inline(const char *line, size_t len, const JsonRpcReq *req,
                               Strbuf *call, Strbuf *out) {
    Inlined args[2];
    size_t n = plan(req, args);
    if (n == 0) return SKYTALE_PATH_ARG_NONE;
    char *named = filename_path(req);
    JsonStr doc = {line, len};
    SkytalePathArg result = SKYTALE_PATH_ARG_REFUSED;
    if (read_planned(args, n, req->id, out)) {
        if (rebuild(doc, req, named ? last_component(named) : NULL, args, n, call)) {
            result = SKYTALE_PATH_ARG_INLINED;
        } else {
            char *path = json_str_dup(args[0].path);
            refuse(out, req->id, path, READ_UNREADABLE, args[0].remedy);
            free(path);
        }
    }
    for (size_t i = 0; i < n; i++) sb_free(&args[i].text);
    free(named);
    return result;
}
