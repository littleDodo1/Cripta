namespace lab1.Interfaces
{
    public interface IBlockCipherTransform
    {
        byte[] TransformBlock(byte[] block, byte[] roundKey);
    }
}
