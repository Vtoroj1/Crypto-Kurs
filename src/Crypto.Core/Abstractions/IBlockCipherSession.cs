namespace Crypto.Core.Abstractions;

public interface IBlockCipherSession : IDisposable
{
    int BlockSizeBytes { get; }

    void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext);

    void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext);
}
