using System.Buffers.Binary;
using System.Numerics;

namespace Crypto.Core.Camellia;

internal static class CamelliaFunctions
{
    public static ulong F(ulong input, ulong subkey)
    {
        Span<byte> x = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(x, input ^ subkey);

        Span<byte> z = stackalloc byte[8];
        z[0] = CamelliaSBox.S1[x[0]];
        z[1] = RotateLeftByte(CamelliaSBox.S1[x[1]], 1); // s2
        z[2] = RotateRightByte(CamelliaSBox.S1[x[2]], 1); // s3
        z[3] = CamelliaSBox.S1[RotateLeftByte(x[3], 1)]; // s4
        z[4] = RotateLeftByte(CamelliaSBox.S1[x[4]], 1); // s2
        z[5] = RotateRightByte(CamelliaSBox.S1[x[5]], 1); // s3
        z[6] = CamelliaSBox.S1[RotateLeftByte(x[6], 1)]; // s4
        z[7] = CamelliaSBox.S1[x[7]]; // s1

        Span<byte> p = stackalloc byte[8];
        p[0] = (byte)(z[0] ^ z[2] ^ z[3] ^ z[5] ^ z[6] ^ z[7]);
        p[1] = (byte)(z[0] ^ z[1] ^ z[3] ^ z[4] ^ z[6] ^ z[7]);
        p[2] = (byte)(z[0] ^ z[1] ^ z[2] ^ z[4] ^ z[5] ^ z[7]);
        p[3] = (byte)(z[1] ^ z[2] ^ z[3] ^ z[4] ^ z[5] ^ z[6]);
        p[4] = (byte)(z[0] ^ z[1] ^ z[5] ^ z[6] ^ z[7]);
        p[5] = (byte)(z[1] ^ z[2] ^ z[4] ^ z[6] ^ z[7]);
        p[6] = (byte)(z[2] ^ z[3] ^ z[4] ^ z[5] ^ z[7]);
        p[7] = (byte)(z[0] ^ z[3] ^ z[4] ^ z[5] ^ z[6]);

        return BinaryPrimitives.ReadUInt64BigEndian(p);
    }

    public static ulong FL(ulong input, ulong subkey)
    {
        uint xLeft = (uint)(input >> 32);
        uint xRight = (uint)input;
        uint kLeft = (uint)(subkey >> 32);
        uint kRight = (uint)subkey;

        uint yRight = BitOperations.RotateLeft(xLeft & kLeft, 1) ^ xRight;
        uint yLeft = (yRight | kRight) ^ xLeft;
        return ((ulong)yLeft << 32) | yRight;
    }

    public static ulong FLInverse(ulong input, ulong subkey)
    {
        uint yLeft = (uint)(input >> 32);
        uint yRight = (uint)input;
        uint kLeft = (uint)(subkey >> 32);
        uint kRight = (uint)subkey;

        uint xLeft = (yRight | kRight) ^ yLeft;
        uint xRight = BitOperations.RotateLeft(xLeft & kLeft, 1) ^ yRight;
        return ((ulong)xLeft << 32) | xRight;
    }

    private static byte RotateLeftByte(byte value, int count)
    {
        count &= 7;
        return (byte)((value << count) | (value >> (8 - count)));
    }

    private static byte RotateRightByte(byte value, int count)
    {
        count &= 7;
        return (byte)((value >> count) | (value << (8 - count)));
    }
}
