/*
 * The at-rest private context and the computation-key conversions the
 * upload needs. Other code calls only the C entry points.
 */
#pragma once

#ifdef __cplusplus
#include <cstdint>
#include <string>
#include <vector>

/* Defined by the context header the unit includes: crypto.h in the client. */
struct PrivateContext;
struct PublicContext;

namespace device_key {
class PrivateContextCipher;
}

/* Regenerate: authenticated but unparseable, or its keystore secret is lost;
 * the file is deleted and keys regenerated. Unreadable files stay on disk. */
enum class LoadOutcome { Loaded, Regenerate, Unreadable };

/* Load `path` into `priv` through `cipher`, re-wrapping the file when the
 * keystore now offers a stronger mode. */
LoadOutcome load_private_context(
    const std::string& path, const device_key::PrivateContextCipher& cipher,
    PrivateContext& priv);

std::vector<int32_t> get_rotation_indices();
PublicContext extract_pub(const PrivateContext& priv);
/* Returns the rotation keys in upload format; writes the multiplication key to *mult. */
std::string ek_encode(const PublicContext& ctx, std::string* mult);

extern "C" {
#endif

/*
 * Load keys from data_dir, or generate them if missing. Returns 0 on success,
 * -1 when generating fails, -2 when the file cannot be read or decrypted (left in place).
 */
int skytale_crypto_ensure(const char* data_dir);


#ifdef __cplusplus
}
#endif
