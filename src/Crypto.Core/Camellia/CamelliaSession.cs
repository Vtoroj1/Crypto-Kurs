using System.Buffers.Binary;
using Crypto.Core.Abstractions;

namespace Crypto.Core.Camellia;

internal sealed class CamelliaSession : IBlockCipherSession
{
    private readonly CamelliaSubkeys _subkeys;
    private bool _disposed;

    public CamelliaSession(ReadOnlySpan<byte> key)
    {
        _subkeys = CamelliaKeySchedule.Create(key);
    }

    public int BlockSizeBytes => 16;

    public void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext)
    {
        ThrowIfDisposed();
        ValidateBlockLengths(plaintext, ciphertext);

        ulong left = BinaryPrimitives.ReadUInt64BigEndian(plaintext[..8]) ^ _subkeys.Kw1;
        ulong right = BinaryPrimitives.ReadUInt64BigEndian(plaintext[8..16]) ^ _subkeys.Kw2;

        for (int round = 0; round < _subkeys.RoundKeys.Length; round++)
        {
            ulong nextLeft = right ^ CamelliaFunctions.F(left, _subkeys.RoundKeys[round]);
            right = left;
            left = nextLeft;

            if ((round + 1) % 6 == 0 && round + 1 < _subkeys.RoundKeys.Length)
            {
                int layer = ((round + 1) / 6 - 1) * 2;
                left = CamelliaFunctions.FL(left, _subkeys.FlKeys[layer]);
                right = CamelliaFunctions.FLInverse(right, _subkeys.FlKeys[layer + 1]);
            }
        }

        BinaryPrimitives.WriteUInt64BigEndian(ciphertext[..8], right ^ _subkeys.Kw3);
        BinaryPrimitives.WriteUInt64BigEndian(ciphertext[8..16], left ^ _subkeys.Kw4);
    }

    public void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        ThrowIfDisposed();
        ValidateBlockLengths(ciphertext, plaintext);

        ulong right = BinaryPrimitives.ReadUInt64BigEndian(ciphertext[..8]) ^ _subkeys.Kw3;
        ulong left = BinaryPrimitives.ReadUInt64BigEndian(ciphertext[8..16]) ^ _subkeys.Kw4;

        for (int round = _subkeys.RoundKeys.Length; round >= 1; round--)
        {
            ulong rightBeforeRound = left ^ CamelliaFunctions.F(right, _subkeys.RoundKeys[round - 1]);
            ulong leftBeforeRound = right;

            if (round > 1 && round % 6 == 1)
            {
                int layer = ((round - 1) / 6 - 1) * 2;
                rightBeforeRound = CamelliaFunctions.FL(rightBeforeRound, _subkeys.FlKeys[layer + 1]);
                leftBeforeRound = CamelliaFunctions.FLInverse(leftBeforeRound, _subkeys.FlKeys[layer]);
            }

            left = leftBeforeRound;
            right = rightBeforeRound;
        }

        BinaryPrimitives.WriteUInt64BigEndian(plaintext[..8], left ^ _subkeys.Kw1);
        BinaryPrimitives.WriteUInt64BigEndian(plaintext[8..16], right ^ _subkeys.Kw2);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _subkeys.Dispose();
        _disposed = true;
    }

    private static void ValidateBlockLengths(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != 16)
        {
            throw new ArgumentException("Camellia обрабатывает блоки ровно по 16 байт.", nameof(input));
        }

        if (output.Length != 16)
        {
            throw new ArgumentException("Буфер результата должен иметь длину ровно 16 байт.", nameof(output));
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
