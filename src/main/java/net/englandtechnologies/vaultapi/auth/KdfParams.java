package net.englandtechnologies.vaultapi.auth;

/**
 * The public Argon2id inputs a client needs to derive its auth value.
 *
 * <p>These are not secret and are not a password verifier. They are returned by the prelogin
 * endpoint.</p>
 *
 * @param version     parameter set version, bumped when the algorithm itself changes
 * @param iterations  Argon2 time cost
 * @param memoryKib   Argon2 memory cost in KiB
 * @param parallelism Argon2 lanes
 */
public record KdfParams(int version, int iterations, int memoryKib, int parallelism) {

    /** The fewest passes that current clients accept from a server (docs/API.md, section 3.2). */
    public static final int CLIENT_FLOOR_ITERATIONS = 3;
    /** The least memory in KiB that current clients accept from a server. */
    public static final int CLIENT_FLOOR_MEMORY_KIB = 65536;

    /**
     * @return true if current clients would refuse these settings (fewer than {@value #CLIENT_FLOOR_ITERATIONS} passes or less
     * than 64 MiB). Accounts created with them could not be used with a normal client.
     */
    public boolean belowClientFloor() {
        return iterations < CLIENT_FLOOR_ITERATIONS || memoryKib < CLIENT_FLOOR_MEMORY_KIB;
    }

    /**
     * Rejects values outside the range the schema allows and clients accept.
     *
     * @return this, for chaining
     * @throws IllegalArgumentException if a value is out of range
     */
    public KdfParams validated() {
        if (version < 1 || version > 255) throw new IllegalArgumentException("kdf version out of range");
        if (iterations < 1 || iterations > 20) throw new IllegalArgumentException("kdf iterations out of range (1-20)");
        if (memoryKib < 8192 || memoryKib > 524_288) {
            throw new IllegalArgumentException("kdf memoryKib out of range (8192-524288)");
        }
        if (parallelism < 1 || parallelism > 16) throw new IllegalArgumentException("kdf parallelism out of range (1-16)");
        return this;
    }
}
