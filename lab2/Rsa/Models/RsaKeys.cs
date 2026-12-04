using System.Numerics;

namespace lab2.Rsa.Models;

public record RsaPublicKey(BigInteger E, BigInteger N);

public record RsaPrivateKey(
    BigInteger D,
    BigInteger N,
    BigInteger? P = null,
    BigInteger? Q = null
);

public record RsaKeyPair(RsaPublicKey PublicKey, RsaPrivateKey PrivateKey);