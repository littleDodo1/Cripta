using System.Numerics;
using System.Threading;
using System.Threading.Tasks;
using lab2.Rsa.Models;

namespace lab2.Rsa;

public interface IRsaEncryptionService
{
    RsaKeyPair CurrentKeyPair { get; }
    RsaKeyPair GenerateNewKeyPair();

    BigInteger Encrypt(BigInteger message, RsaPublicKey? customPublicKey = null);

    BigInteger Decrypt(BigInteger ciphertext, RsaPrivateKey? customPrivateKey = null);


    byte[] EncryptBytes(byte[] data, RsaPublicKey? customPublicKey = null);

    byte[] DecryptBytes(byte[] encryptedData, RsaPrivateKey? customPrivateKey = null);

    Task EncryptFileAsync(
        string inputFilePath,
        string outputFilePath,
        RsaPublicKey? customPublicKey = null,
        CancellationToken cancellationToken = default);

    Task DecryptFileAsync(
        string encryptedFilePath,
        string outputFilePath,
        RsaPrivateKey? customPrivateKey = null,
        CancellationToken cancellationToken = default);
}