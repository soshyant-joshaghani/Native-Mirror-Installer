package app.nativemirror.installer;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Ed25519 signature verification, and nothing else: a line-by-line Java transcription of the reference code in
 * RFC 8032, section 6 ({@code verify}, with its point arithmetic in extended coordinates over BigInteger).
 *
 * <p>Why it exists: Android's own crypto provider has Ed25519 only on recent releases, and the shell runs from
 * Android 8 (API 26). Verifying one descriptor is a few milliseconds of BigInteger work, and every value
 * involved is public (the key, the message, the signature), so the reference code's lack of constant-time
 * arithmetic does not matter here. It is checked against the RFC's own test vectors and the shared vector in
 * tests/, and against thousands of signatures from Python's {@code cryptography}.
 *
 * <p>Beyond the RFC's code, as the RFC's text requires: S must be below the group order (no malleable
 * signatures), and a public key or R whose y is not below p is refused.
 */
public final class Ed25519 {

    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger Q = BigInteger.ONE.shiftLeft(252)
            .add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger TWO = BigInteger.valueOf(2);
    private static final BigInteger D = BigInteger.valueOf(-121665)
            .multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P);
    private static final BigInteger SQRT_M1 = TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
    private static final BigInteger[] G;

    static {
        final BigInteger gy = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P);
        final BigInteger gx = recoverX(gy, 0);
        G = new BigInteger[]{gx, gy, BigInteger.ONE, gx.multiply(gy).mod(P)};
    }

    private Ed25519() {
    }

    /** True when {@code signature} (64 bytes) is {@code publicKey}'s (32 bytes) over {@code message}. */
    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        if (publicKey == null || signature == null || message == null
                || publicKey.length != 32 || signature.length != 64) {
            return false;
        }
        final BigInteger[] a = decompress(publicKey);
        if (a == null) {
            return false;
        }
        final byte[] rBytes = Arrays.copyOfRange(signature, 0, 32);
        final BigInteger[] r = decompress(rBytes);
        if (r == null) {
            return false;
        }
        final BigInteger s = littleEndian(Arrays.copyOfRange(signature, 32, 64));
        if (s.compareTo(Q) >= 0) {
            return false;
        }
        final MessageDigest sha512;
        try {
            sha512 = MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
        sha512.update(rBytes);
        sha512.update(publicKey);
        sha512.update(message);
        final BigInteger h = littleEndian(sha512.digest()).mod(Q);
        final BigInteger[] sB = multiply(s, G);
        final BigInteger[] hA = multiply(h, a);
        return equal(sB, add(r, hA));
    }

    private static BigInteger littleEndian(byte[] bytes) {
        final byte[] big = new byte[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            big[i] = bytes[bytes.length - 1 - i];
        }
        return new BigInteger(1, big);
    }

    private static BigInteger[] add(BigInteger[] p, BigInteger[] q) {
        final BigInteger a = p[1].subtract(p[0]).multiply(q[1].subtract(q[0])).mod(P);
        final BigInteger b = p[1].add(p[0]).multiply(q[1].add(q[0])).mod(P);
        final BigInteger c = TWO.multiply(p[3]).multiply(q[3]).multiply(D).mod(P);
        final BigInteger d = TWO.multiply(p[2]).multiply(q[2]).mod(P);
        final BigInteger e = b.subtract(a);
        final BigInteger f = d.subtract(c);
        final BigInteger g = d.add(c);
        final BigInteger h = b.add(a);
        return new BigInteger[]{
                e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P),
        };
    }

    private static BigInteger[] multiply(BigInteger scalar, BigInteger[] point) {
        BigInteger[] result = {BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO};
        BigInteger[] addend = point;
        BigInteger s = scalar;
        while (s.signum() > 0) {
            if (s.testBit(0)) {
                result = add(result, addend);
            }
            addend = add(addend, addend);
            s = s.shiftRight(1);
        }
        return result;
    }

    private static boolean equal(BigInteger[] p, BigInteger[] q) {
        return p[0].multiply(q[2]).subtract(q[0].multiply(p[2])).mod(P).signum() == 0
                && p[1].multiply(q[2]).subtract(q[1].multiply(p[2])).mod(P).signum() == 0;
    }

    private static BigInteger recoverX(BigInteger y, int sign) {
        if (y.compareTo(P) >= 0) {
            return null;
        }
        final BigInteger x2 = y.multiply(y).subtract(BigInteger.ONE)
                .multiply(D.multiply(y).multiply(y).add(BigInteger.ONE).modInverse(P)).mod(P);
        if (x2.signum() == 0) {
            return sign == 1 ? null : BigInteger.ZERO;
        }
        BigInteger x = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P);
        if (x.multiply(x).subtract(x2).mod(P).signum() != 0) {
            x = x.multiply(SQRT_M1).mod(P);
        }
        if (x.multiply(x).subtract(x2).mod(P).signum() != 0) {
            return null;
        }
        if ((x.testBit(0) ? 1 : 0) != sign) {
            x = P.subtract(x);
        }
        return x;
    }

    private static BigInteger[] decompress(byte[] bytes) {
        BigInteger y = littleEndian(bytes);
        final int sign = y.testBit(255) ? 1 : 0;
        y = y.clearBit(255);
        final BigInteger x = recoverX(y, sign);
        if (x == null) {
            return null;
        }
        return new BigInteger[]{x, y, BigInteger.ONE, x.multiply(y).mod(P)};
    }
}
