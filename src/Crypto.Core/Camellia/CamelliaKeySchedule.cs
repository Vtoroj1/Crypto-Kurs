using System.Buffers.Binary;

namespace Crypto.Core.Camellia;

internal static class CamelliaKeySchedule
{
    private const ulong Sigma1 = 0xA09E667F3BCC908BUL;
    private const ulong Sigma2 = 0xB67AE8584CAA73B2UL;
    private const ulong Sigma3 = 0xC6EF372FE94F82BEUL;
    private const ulong Sigma4 = 0x54FF53A5F1D36F1CUL;
    private const ulong Sigma5 = 0x10E527FADE682D1DUL;
    private const ulong Sigma6 = 0xB05688C2B3E6C1FDUL;

    public static CamelliaSubkeys Create(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Длина ключа Camellia должна составлять 16, 24 или 32 байта.", nameof(key));
        }

        ulong klHigh = BinaryPrimitives.ReadUInt64BigEndian(key[..8]);
        ulong klLow = BinaryPrimitives.ReadUInt64BigEndian(key[8..16]);
        ulong krHigh;
        ulong krLow;

        if (key.Length == 16)
        {
            krHigh = 0;
            krLow = 0;
        }
        else if (key.Length == 24)
        {
            krHigh = BinaryPrimitives.ReadUInt64BigEndian(key[16..24]);
            krLow = ~krHigh;
        }
        else
        {
            krHigh = BinaryPrimitives.ReadUInt64BigEndian(key[16..24]);
            krLow = BinaryPrimitives.ReadUInt64BigEndian(key[24..32]);
        }

        (ulong kaHigh, ulong kaLow) = GenerateKa(klHigh, klLow, krHigh, krLow);

        var result = new CamelliaSubkeys(key.Length == 16 ? 18 : 24);
        if (key.Length == 16)
        {
            Fill128BitSchedule(result, klHigh, klLow, kaHigh, kaLow);
        }
        else
        {
            (ulong kbHigh, ulong kbLow) = GenerateKb(kaHigh, kaLow, krHigh, krLow);
            Fill192Or256BitSchedule(result, klHigh, klLow, krHigh, krLow,
                kaHigh, kaLow, kbHigh, kbLow);
        }

        return result;
    }

    private static (ulong High, ulong Low) GenerateKa(
        ulong klHigh, ulong klLow, ulong krHigh, ulong krLow)
    {
        ulong d1 = klHigh ^ krHigh;
        ulong d2 = klLow ^ krLow;

        d2 ^= CamelliaFunctions.F(d1, Sigma1);
        d1 ^= CamelliaFunctions.F(d2, Sigma2);
        d1 ^= klHigh;
        d2 ^= klLow;
        d2 ^= CamelliaFunctions.F(d1, Sigma3);
        d1 ^= CamelliaFunctions.F(d2, Sigma4);

        return (d1, d2);
    }

    private static (ulong High, ulong Low) GenerateKb(
        ulong kaHigh, ulong kaLow, ulong krHigh, ulong krLow)
    {
        ulong d1 = kaHigh ^ krHigh;
        ulong d2 = kaLow ^ krLow;

        d2 ^= CamelliaFunctions.F(d1, Sigma5);
        d1 ^= CamelliaFunctions.F(d2, Sigma6);
        return (d1, d2);
    }

    private static void Fill128BitSchedule(
        CamelliaSubkeys s, ulong klHigh, ulong klLow, ulong kaHigh, ulong kaLow)
    {
        (s.Kw1, s.Kw2) = RotateLeft128(klHigh, klLow, 0);

        SetRoundPair(s.RoundKeys, 0, kaHigh, kaLow, 0);
        SetRoundPair(s.RoundKeys, 2, klHigh, klLow, 15);
        SetRoundPair(s.RoundKeys, 4, kaHigh, kaLow, 15);
        SetFlPair(s.FlKeys, 0, kaHigh, kaLow, 30);
        SetRoundPair(s.RoundKeys, 6, klHigh, klLow, 45);

        (s.RoundKeys[8], _) = RotateLeft128(kaHigh, kaLow, 45);
        (_, s.RoundKeys[9]) = RotateLeft128(klHigh, klLow, 60);
        (s.RoundKeys[10], s.RoundKeys[11]) = RotateLeft128(kaHigh, kaLow, 60);

        SetFlPair(s.FlKeys, 2, klHigh, klLow, 77);
        SetRoundPair(s.RoundKeys, 12, klHigh, klLow, 94);
        SetRoundPair(s.RoundKeys, 14, kaHigh, kaLow, 94);
        SetRoundPair(s.RoundKeys, 16, klHigh, klLow, 111);

        (s.Kw3, s.Kw4) = RotateLeft128(kaHigh, kaLow, 111);
    }

    private static void Fill192Or256BitSchedule(
        CamelliaSubkeys s,
        ulong klHigh, ulong klLow,
        ulong krHigh, ulong krLow,
        ulong kaHigh, ulong kaLow,
        ulong kbHigh, ulong kbLow)
    {
        (s.Kw1, s.Kw2) = RotateLeft128(klHigh, klLow, 0);

        SetRoundPair(s.RoundKeys, 0, kbHigh, kbLow, 0);
        SetRoundPair(s.RoundKeys, 2, krHigh, krLow, 15);
        SetRoundPair(s.RoundKeys, 4, kaHigh, kaLow, 15);
        SetFlPair(s.FlKeys, 0, krHigh, krLow, 30);
        SetRoundPair(s.RoundKeys, 6, kbHigh, kbLow, 30);
        SetRoundPair(s.RoundKeys, 8, klHigh, klLow, 45);
        SetRoundPair(s.RoundKeys, 10, kaHigh, kaLow, 45);
        SetFlPair(s.FlKeys, 2, klHigh, klLow, 60);
        SetRoundPair(s.RoundKeys, 12, krHigh, krLow, 60);
        SetRoundPair(s.RoundKeys, 14, kbHigh, kbLow, 60);
        SetRoundPair(s.RoundKeys, 16, klHigh, klLow, 77);
        SetFlPair(s.FlKeys, 4, kaHigh, kaLow, 77);
        SetRoundPair(s.RoundKeys, 18, krHigh, krLow, 94);
        SetRoundPair(s.RoundKeys, 20, kaHigh, kaLow, 94);
        SetRoundPair(s.RoundKeys, 22, klHigh, klLow, 111);

        (s.Kw3, s.Kw4) = RotateLeft128(kbHigh, kbLow, 111);
    }

    private static void SetRoundPair(ulong[] destination, int index,
        ulong high, ulong low, int rotation)
    {
        (destination[index], destination[index + 1]) = RotateLeft128(high, low, rotation);
    }

    private static void SetFlPair(ulong[] destination, int index,
        ulong high, ulong low, int rotation)
    {
        (destination[index], destination[index + 1]) = RotateLeft128(high, low, rotation);
    }

    private static (ulong High, ulong Low) RotateLeft128(ulong high, ulong low, int count)
    {
        count &= 127;
        if (count == 0)
        {
            return (high, low);
        }

        if (count == 64)
        {
            return (low, high);
        }

        if (count < 64)
        {
            return (
                (high << count) | (low >> (64 - count)),
                (low << count) | (high >> (64 - count)));
        }

        int residual = count - 64;
        return (
            (low << residual) | (high >> (64 - residual)),
            (high << residual) | (low >> (64 - residual)));
    }
}
