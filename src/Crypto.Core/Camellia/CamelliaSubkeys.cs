namespace Crypto.Core.Camellia;

internal sealed class CamelliaSubkeys : IDisposable
{
    public CamelliaSubkeys(int rounds)
    {
        RoundKeys = new ulong[rounds];
        FlKeys = new ulong[rounds == 18 ? 4 : 6];
    }

    public ulong Kw1 { get; set; }
    public ulong Kw2 { get; set; }
    public ulong Kw3 { get; set; }
    public ulong Kw4 { get; set; }
    public ulong[] RoundKeys { get; }
    public ulong[] FlKeys { get; }

    public void Dispose()
    {
        Array.Clear(RoundKeys);
        Array.Clear(FlKeys);
        Kw1 = Kw2 = Kw3 = Kw4 = 0;
    }
}
