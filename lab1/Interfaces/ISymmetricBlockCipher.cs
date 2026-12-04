namespace lab1.Interfaces
{
    public interface ISymmetricBlockCipher
    {
        int BlockSize { get; }
        void SetKey(byte[] key);
        byte[] EncryptBlock(byte[] block);
        byte[] DecryptBlock(byte[] block);
    }    
}
