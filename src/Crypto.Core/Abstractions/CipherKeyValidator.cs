namespace Crypto.Core.Abstractions;

public static class CipherKeyValidator
{
    public static void Validate(IBlockCipher cipher, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        var keySizeBits = checked(key.Length * 8);
        if (!cipher.SupportedKeySizesBits.Contains(keySizeBits))
        {
            var supported = string.Join(", ", cipher.SupportedKeySizesBits);
            throw new ArgumentException(
                $"Алгоритм {cipher.Name} не поддерживает ключ длиной {keySizeBits} бит. " +
                $"Допустимые размеры: {supported} бит.",
                nameof(key));
        }
    }
}
