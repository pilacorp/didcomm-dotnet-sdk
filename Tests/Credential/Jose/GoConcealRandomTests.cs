using System.Text;
using Pila.CredentialSdk.DidComm.Credential.Jose;
using Xunit;

namespace Pila.CredentialSdk.DidComm.Tests.Credential.Jose;

/// <summary>Conceal fed the random bytes Go v1.14.1 was fed (crypto/rand.Reader replaced) gives Go's output.</summary>
public class GoConcealRandomTests
{
    [Theory] // JO-144
    [InlineData(1UL, "{\"a\":1}", "a", 0, false, "{\"_sd\":[\"oCOEdru-lH5tsmk-gWR5OpGv3fPVBawE00UDVv0cbvU\"],\"_sd_alg\":\"sha-256\"} WyJiSUtsWXN1QWpSRFdNcjZKeUZFLXZ3IiwiYSIsMV0")]
    [InlineData(2UL, "{\"o\":{\"n\":[1,2,3]}}", "o.n.1 o.n o", 0, false, "{\"_sd\":[\"v2f89xz_yQGT8V8EBY6-F8pgxnoE_aByPXrivMd7oEo\"],\"_sd_alg\":\"sha-256\"} WyJ4T3F3WFRWd0I4WXk4OXUwaEltU1RRIiwyXQ~WyJWU3NJX2d3MU9nMUtId0NzMml4R09nIiwibiIsWzEseyIuLi4iOiJTd0ZlVXZWUU1wY2VoOVJrTlJFd2FVQVlzNzBDakhYMHVrYkc3bmV0Y2pBIn0sM11d~WyItLXBueGVqU2gzeGVPOE9YcGxtVW5nIiwibyIseyJfc2QiOlsieDFhSDdTeXp3NXpFTVlfTm5YNmZMMmF2OEQ3YkZrNkxvblR2TU9Sd3NMWSJdfV0")]
    [InlineData(3UL, "{\"n\":[\"a\"]}", "", 5, false, "{\"_sd\":[\"9CmNo1J4xQErvv6BjOGOSKaKE6I20Kkkayg6_obLxuY\",\"Lp4u6XERe1x51YmgR66ntq-_IlgFdeRwB7X6XfWiv9s\",\"_d_EenB7rg6HpP2iU9HiFRUIR7OgCCFleCuJAjDohFg\",\"jn9aL9xRdq2De9iruplHaC4Tc5n9itJn-6GL3-Yu0u4\",\"yS0dqI7R7X04Jel41ysaVfK3g4S6a-xS8-2UQatZnL4\"],\"_sd_alg\":\"sha-256\",\"n\":[{\"...\":\"dVZ1km5lxCpBPb-1vrA5oQKN4ckzlmPRPPnAarHtO1k\"},{\"...\":\"wT83OxCj4RX2HjSn9tOgidccNApuYGkucw62i7Ck_gw\"},{\"...\":\"-2uHRgNc10ou6RoSKKXavmF6hxv6QWVZeORCY6TIqsU\"},{\"...\":\"W2tjNxiMcw6vqyRdmruIKs6NgNMX2U2gSiqsIPuOf-0\"},{\"...\":\"MNTSnrYaagfU0vZCjMNJaGLPcpHS3m2p0i_zhW467Xg\"},\"a\"]}")]
    [InlineData(4UL, "{\"n\":[]}", "", 3, false, "{\"_sd\":[\"Fd6tbrLa3Ds3jTLwLyFX_Ts06ZJ2ivTmsEkawbwRj2Y\",\"HTdDriC5mIY2KVPoS5SH8o4vncugPnQekHIJeJpBMno\",\"VUjdxpcDHfgrqrehia8N9b4gWiZQbJEiaZc2y0QwpOo\"],\"_sd_alg\":\"sha-256\",\"n\":[{\"...\":\"eC4shxsb0sslg_ue-9Fdp9tSEabp02DslgagcVUiWeM\"},{\"...\":\"aUnTrsmjvvxOp7Ag8vzulzBwEehfTSDE1SkrSCXag6I\"},{\"...\":\"E4j982kkAQ5BLT_lNs8LvHMIZppt8c90VmN4jNSw1-U\"}]}")]
    [InlineData(5UL, "{\"n\":[\"a\",\"b\",\"c\"]}", "n.0", 4, false, "{\"_sd\":[\"5Mn3zsztiKaFu28N5AS777KJ1I_jWA40MrhE41jRjmI\",\"AS4BKo9-b6Rpen6D0P06wmODgmgwh0rhgyVhBAUaYnM\",\"P3-tIFRXCMCxwbrpknmwpUXSvGfRJcn68TOofDz-63w\",\"pkzjkKxI8kckodarQV02DFUJuylVPUD1Kdo1abwe_Pc\"],\"_sd_alg\":\"sha-256\",\"n\":[{\"...\":\"3h-nGyTNgjMi_XqE6zBxCFhrInfGe_LW_2UZcUhGCQ8\"},{\"...\":\"EnUZIoZHrPiESMwp8o_SQh0xiL1sw7bSB1c8L0PNews\"},{\"...\":\"BrK5zX-QRSah8FllsvCZgF_pUpJgcbXFg6BEnu2r8VM\"},{\"...\":\"9_XlKktKnu7kc0qoVkn3giUgJskpzuQUthc5LfbUtqE\"},\"b\",\"c\"]} WyJ6U1BTVDNGQ2RPZEVOREkzdVRLUTlRIiwiYSJd")]
    [InlineData(6UL, "{\"o\":{\"n\":[\"a\",\"b\"],\"x\":\"y\"}}", "o.x o.n.0", 3, false, "{\"_sd\":[\"329kzaqFZWzBYyftdKEIL5yqrTtkS3vPfhxY8jdhmKA\",\"59HhkTUdm0B5pdRJw2WPRHNYpteifLxV2NT1Kuz2sUs\",\"wzGdBjV6SrlJ0DDU5x0YlLepYuoAKao_PSW0SARN3cU\"],\"_sd_alg\":\"sha-256\",\"o\":{\"_sd\":[\"4cHR9W61zNAwgH4_2ttlKBv879OPAoDyUuVki1n-1NU\",\"TRv6JFkoNfqnySrnGx77M-QQB5yVTgnNQrJNAY7McgU\",\"ss9BkU1bwHYRJUj4yKQR6eE2JZIz9mGwUEIDCGYpQAg\"],\"n\":[{\"...\":\"3HeGGFRq-ca72ySFuC4QigzEwEHTFArM7ZkdhVjrpwE\"},{\"...\":\"vsl2nH-CwsU5BVkBdu-hwiE4Y0EckmyqR8Kq9fvDQdo\"},{\"...\":\"az6IF8G5KbJcDlSKe94_Kxa5P8LkOxFOEMIVqtBO9TE\"},\"b\"]}} WyJKWXpkU3RveTdaeWY5VTVqZFdybGdnIiwiYSJd~WyItNC1yS3NjaDhzam1kcWNuYUZFOWt3IiwieCIsInkiXQ")]
    [InlineData(7UL, "{\"n\":[\"a\",\"b\"]}", "n.1", 6, true, "{\"_sd\":[\"-0D4dseYCe0YVGDeYS0t_HaCC9_k2DsF12gZ2r64U64\",\"MFHLucCUtesKpZZ3GXFVdAevLa3Rw5vLaNE5BrCKL3g\",\"QV-5f-as0-n57vzwmIEt5ymY7Zd7yS-yTX5JDoESeQs\",\"VhnUZ7_4TmHNAjJfKAdfaB7cvpkv1PpycWIwwsSjPdc\",\"dR-hlYVcAsEK5um1BKAgbMCX2EAXQxeRAIFkIv01M44\",\"ipdp_7zBi2bHnEyrYHf7RlSdx5ZizsWQ0qUxdQoL0vU\"],\"_sd_alg\":\"sha-256\",\"n\":[\"a\",{\"...\":\"U6kyrBF8ejUUluNea-MPQU2wXDyYu0UsFP8T5uPYLvQ\"}]} WyJmdlRvUlVRaloxTDd0V3VQTWFJNkVBIiwiYiJd")]
    public void SameRandomnessSameBytes(ulong seed, string claims, string paths, int minDigests, bool noArrayDecoys, string go)
    {
        var state = seed;
        byte[] Next(int n) => Enumerable.Range(0, n).Select(_ => (byte)((state = unchecked(state * 6364136223846793005UL + 1442695040888963407UL)) >> 56)).ToArray();
        // Go crypto/rand.Int: as few bytes as hold max-1, the top one masked, redrawn until below max.
        int Int(int max)
        {
            var bits = 32 - System.Numerics.BitOperations.LeadingZeroCount((uint)(max - 1));
            while (bits > 0)
            {
                var b = Next((bits + 7) / 8);
                b[0] &= (byte)((1 << (bits % 8 == 0 ? 8 : bits % 8)) - 1);
                var v = b.Aggregate(0, (acc, x) => acc << 8 | x);
                if (v < max) return v;
            }
            return 0;
        }
        var list = paths.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => (IReadOnlyList<object?>)p.Split('.').Select(e => int.TryParse(e, out var i) ? (object?)i : e).ToList()).ToList();
        var (payload, disclosures) = SelectiveDisclosure.Conceal(JoseJson.DecodeObject(Encoding.UTF8.GetBytes(claims)), list,
            new ConcealOptions { MinDigests = minDigests, NoArrayDecoys = noArrayDecoys, Random = Next, Position = Int });
        Assert.Equal(go, (Encoding.UTF8.GetString(JoseJson.Encode(payload)) + " " + string.Join("~", disclosures.Select(d => d.Encoded))).TrimEnd());
    }
}
