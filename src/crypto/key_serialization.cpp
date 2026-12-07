/* The free for crypto-returned bytes. */
#include "key_serialization.h"

#include <cstdlib>

extern "C" {


void skytale_free_bytes(uint8_t* ptr) {
    free(ptr);
}


}  // extern "C"
