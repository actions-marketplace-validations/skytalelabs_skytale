/*
 * The host encrypts a vector of VEC_LEN values per request and reads back a
 * vector of VEC_LEN values; it assigns no meaning to either.
 */
#ifndef SKYTALE_WIRE_SHAPE_H
#define SKYTALE_WIRE_SHAPE_H

/* BFV ring row = ring_dim/2. */
#define RING_SLOTS       4096
/* Both ring rows. An enum, so the product is not recomputed in int per use. */
enum { VEC_LEN = 2 * RING_SLOTS };

#endif /* SKYTALE_WIRE_SHAPE_H */
