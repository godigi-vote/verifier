package lks.evote.mirror;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import lks.evote.log.Hashing;

/**
 * What a HASH MIRROR holds, and all it holds -- README decision 57.
 *
 * The ordered leaf hashes of the log, one uppercase hex hash a line, in leaf
 * order. That is the whole of it: 32 bytes a leaf against the 12.3 MB a Rīga
 * ballot serialises to, which is the ratio -- about 400,000 to 1 -- that made
 * one mirror role into two.
 *
 * WHY THIS IS ENOUGH TO DO THE JOB. Question 56's receipt check is a statement
 * about hashes, and section 55.3's diff is a statement about hashes: detecting
 * that a leaf is missing never requires the ballot that was in it. A hash mirror
 * can therefore serve every voter's check and every diff, and cannot reproduce
 * the record -- which is the full mirror's job and the reason both exist.
 *
 * WHY TEXT. docs/LOG-SPEC.md has to be implementable by somebody who has not
 * read this file, and 64 hex characters and a newline are not a format anybody
 * can get subtly wrong. It costs 65 bytes a leaf against 32, which §57.1
 * priced: about 650 MB at ten million ballots, where the leaves would be 123 TB.
 *
 * ONE HASH A LINE AND NO HEADER, deliberately: the store's meaning depends
 * entirely on its order and its length, and a header would be a second place to
 * record a length that the file already has. A store is checked by recomputing
 * a root from it and comparing against a head somebody signed, which is what
 * Diff does -- never by trusting a count it carries about itself.
 */
public final class HashStore {

    private HashStore() {
    }

    /** Reads a store, or throws -- a malformed store is an operator's problem, not a voter's. */
    public static List<byte[]> read(Path file) throws IOException {
        List<byte[]> out = new ArrayList<>();
        int line = 0;
        for (String raw : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            line++;
            String hex = raw.trim();
            if (hex.isEmpty()) {
                continue;
            }
            if (hex.length() != Hashing.HASH_LENGTH * 2) {
                throw new IOException(file + " line " + line + " is "
                        + hex.length() + " characters, not " + (Hashing.HASH_LENGTH * 2)
                        + ": a store whose lines are not all hashes has been truncated"
                        + " or had something else written into it");
            }
            out.add(Hashing.unhex(hex));
        }
        return out;
    }

    public static void write(Path file, List<byte[]> leafHashes) throws IOException {
        StringBuilder out = new StringBuilder(leafHashes.size() * 65);
        for (byte[] h : leafHashes) {
            if (h == null || h.length != Hashing.HASH_LENGTH) {
                throw new IllegalArgumentException("a store holds leaf hashes and nothing else");
            }
            out.append(Hashing.hex(h).toUpperCase(java.util.Locale.ROOT)).append('\n');
        }
        Files.writeString(file, out.toString(), StandardCharsets.UTF_8);
    }

    /** Bytes a store of n leaves occupies in this format, which §57.1's table is computed from. */
    public static long bytesFor(long leaves) {
        return leaves * (Hashing.HASH_LENGTH * 2L + 1L);
    }
}
