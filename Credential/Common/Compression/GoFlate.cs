using System.Buffers.Binary;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Compression;

/// <summary>
/// DEFLATE as Go's compress/flate does it, so compressed bytes are the ones Go writes: the compressor is a port of
/// Go 1.26 deflate.go (levels 2 to 9), huffman_code.go, huffman_bit_writer.go and token.go, the decompressor of
/// inflate.go (same accept and reject decisions, and the exact end of the stream, which gzip needs to find the next
/// member). Compressed bytes are not part of any format's contract, but a signed token that carries them
/// (a Token Status List) is then byte for byte what Go signs. Go makes no promise that its output stays the same
/// across releases; Tests/Credential/Common/GoFlateTests.cs pins it to Go 1.26 for many inputs.
/// </summary>
internal static class GoFlate
{
    // ============================================================================================ compress

    /// <summary>Raw DEFLATE of <paramref name="data"/> as <c>flate.NewWriter(w, level)</c>, one Write and a Close. Level -1 is 6.</summary>
    public static byte[] Deflate(ReadOnlySpan<byte> data, int level)
    {
        if (level == -1) level = 6;
        if (level is < 2 or > 9) throw new ArgumentOutOfRangeException(nameof(level), "levels 2 to 9 only");
        var output = new MemoryStream();
        var compressor = new Compressor(output, level);
        compressor.Write(data);
        compressor.Close();
        return output.ToArray();
    }

    private const int WindowSize = 1 << 15;
    private const int WindowMask = WindowSize - 1;
    private const int MinMatchLength = 4;
    private const int MaxMatchLength = 258;
    private const int BaseMatchLength = 3;
    private const int BaseMatchOffset = 1;
    private const int MaxFlateBlockTokens = 1 << 14;
    private const int MaxStoreBlockSize = 65535;
    private const int HashBits = 17;
    private const int HashSize = 1 << HashBits;
    private const int HashMask = HashSize - 1;
    private const int MaxHashOffset = 1 << 24;
    private const int SkipNever = int.MaxValue;
    private const uint HashMul = 0x1e35a7bd;

    private const int MaxNumLit = 286;
    private const int OffsetCodeCount = 30;
    private const int EndBlockMarker = 256;
    private const int LengthCodesStart = 257;
    private const int CodegenCodeCount = 19;
    private const int BadCode = 255;

    // good, lazy, nice, chain, fastSkipHashing for levels 2 to 9.
    private static readonly (int Good, int Lazy, int Nice, int Chain, int FastSkip)[] Levels =
    [
        (4, 0, 16, 8, 5), (4, 0, 32, 32, 6), (4, 4, 16, 16, SkipNever), (8, 16, 32, 32, SkipNever),
        (8, 16, 128, 128, SkipNever), (8, 32, 128, 256, SkipNever), (32, 128, 258, 1024, SkipNever), (32, 258, 258, 4096, SkipNever),
    ];

    // Token: bit 30 set for a match; length - 3 in bits 22 to 29; offset - 1 (or the literal) in the low 22 bits.
    private const uint LengthShift = 22;
    private const uint OffsetMask = (1u << (int)LengthShift) - 1;
    private const uint MatchType = 1u << 30;

    private static readonly uint[] LengthCodes =
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
        16, 16, 16, 16, 16, 16, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 18, 18, 18, 18, 18, 18, 18, 18, 19, 19, 19, 19, 19, 19, 19, 19,
        20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21, 21,
        22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 23, 23, 23, 23, 23, 23, 23, 23, 23, 23, 23, 23, 23,
        24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
        25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25,
        26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26, 26,
        27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 27, 28,
    ];

    private static readonly uint[] OffsetCodes =
    [
        0, 1, 2, 3, 4, 4, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 8, 8, 9, 9, 9, 9, 9, 9, 9, 9,
        10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11,
        12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
        13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13,
        14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
        14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
        15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
        15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    ];

    private static uint LengthCode(uint length) => LengthCodes[length];

    private static uint OffsetCode(uint offset)
    {
        if (offset < OffsetCodes.Length) return OffsetCodes[offset];
        if (offset >> 7 < OffsetCodes.Length) return OffsetCodes[offset >> 7] + 14;
        return OffsetCodes[offset >> 14] + 28;
    }

    private static readonly sbyte[] LengthExtraBits =
        [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];

    private static readonly uint[] LengthBase =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 255];

    private static readonly sbyte[] OffsetExtraBits =
        [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

    private static readonly uint[] OffsetBase =
    [
        0x000000, 0x000001, 0x000002, 0x000003, 0x000004, 0x000006, 0x000008, 0x00000c, 0x000010, 0x000018,
        0x000020, 0x000030, 0x000040, 0x000060, 0x000080, 0x0000c0, 0x000100, 0x000180, 0x000200, 0x000300,
        0x000400, 0x000600, 0x000800, 0x000c00, 0x001000, 0x001800, 0x002000, 0x003000, 0x004000, 0x006000,
    ];

    private static readonly int[] CodegenOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    // ------------------------------------------------------------------------------------ huffman codes

    private struct HCode
    {
        public ushort Code, Len;
    }

    private struct LiteralNode
    {
        public ushort Literal;
        public int Freq;
    }

    private sealed class HuffmanEncoder(int size)
    {
        public readonly HCode[] Codes = new HCode[size];
        private readonly int[] _bitCount = new int[17];

        public int BitLength(int[] freq)
        {
            var total = 0;
            for (var i = 0; i < freq.Length; i++)
            {
                if (freq[i] != 0) total += freq[i] * Codes[i].Len;
            }
            return total;
        }

        private static readonly Comparison<LiteralNode> ByFreq = (a, b) =>
            a.Freq == b.Freq ? a.Literal.CompareTo(b.Literal) : a.Freq.CompareTo(b.Freq);

        private static readonly Comparison<LiteralNode> ByLiteral = (a, b) => a.Literal.CompareTo(b.Literal);

        private int[] BitCounts(LiteralNode[] list, int n, int maxBits)
        {
            list[n] = new LiteralNode { Literal = ushort.MaxValue, Freq = int.MaxValue };
            if (maxBits > n - 1) maxBits = n - 1;

            var levelNo = new int[16];
            var lastFreq = new int[16];
            var nextCharFreq = new int[16];
            var nextPairFreq = new int[16];
            var needed = new int[16];
            var leafCounts = new int[16, 16];

            for (var level = 1; level <= maxBits; level++)
            {
                levelNo[level] = level;
                lastFreq[level] = list[1].Freq;
                nextCharFreq[level] = list[2].Freq;
                nextPairFreq[level] = list[0].Freq + list[1].Freq;
                leafCounts[level, level] = 2;
                if (level == 1) nextPairFreq[level] = int.MaxValue;
            }

            needed[maxBits] = 2 * n - 4;

            var lv = maxBits;
            while (true)
            {
                if (nextPairFreq[lv] == int.MaxValue && nextCharFreq[lv] == int.MaxValue)
                {
                    needed[lv] = 0;
                    nextPairFreq[lv + 1] = int.MaxValue;
                    lv++;
                    continue;
                }

                var prevFreq = lastFreq[lv];
                if (nextCharFreq[lv] < nextPairFreq[lv])
                {
                    var count = leafCounts[lv, lv] + 1;
                    lastFreq[lv] = nextCharFreq[lv];
                    leafCounts[lv, lv] = count;
                    nextCharFreq[lv] = list[count].Freq;
                }
                else
                {
                    lastFreq[lv] = nextPairFreq[lv];
                    for (var j = 0; j < lv; j++) leafCounts[lv, j] = leafCounts[lv - 1, j];
                    needed[levelNo[lv] - 1] = 2;
                }

                if (--needed[lv] == 0)
                {
                    if (levelNo[lv] == maxBits) break;
                    nextPairFreq[levelNo[lv] + 1] = prevFreq + lastFreq[lv];
                    lv++;
                }
                else
                {
                    while (needed[lv - 1] > 0) lv--;
                }
            }

            if (leafCounts[maxBits, maxBits] != n) throw new InvalidOperationException("leafCounts[maxBits][maxBits] != n");

            var bitCount = new int[maxBits + 1];
            var bits = 1;
            for (var level = maxBits; level > 0; level--)
            {
                bitCount[bits] = leafCounts[maxBits, level] - leafCounts[maxBits, level - 1];
                bits++;
            }
            return bitCount;
        }

        private void AssignEncodingAndSize(int[] bitCount, LiteralNode[] list, int count)
        {
            ushort code = 0;
            for (var n = 0; n < bitCount.Length; n++)
            {
                var bits = bitCount[n];
                code <<= 1;
                if (n == 0 || bits == 0) continue;
                // list[count-bits .. count] are encoded with n bits, in literal order.
                Array.Sort(list, count - bits, bits, Comparer<LiteralNode>.Create(ByLiteral));
                for (var i = count - bits; i < count; i++)
                {
                    Codes[list[i].Literal] = new HCode { Code = ReverseBits(code, (byte)n), Len = (ushort)n };
                    code++;
                }
                count -= bits;
            }
        }

        /// <summary>The minimum code for the frequencies, no code longer than <paramref name="maxBits"/> bits.</summary>
        public void Generate(int[] freq, int maxBits)
        {
            var list = new LiteralNode[freq.Length + 1];
            var count = 0;
            for (var i = 0; i < freq.Length; i++)
            {
                if (freq[i] != 0)
                {
                    list[count++] = new LiteralNode { Literal = (ushort)i, Freq = freq[i] };
                }
                else
                {
                    Codes[i].Len = 0;
                }
            }

            if (count <= 2)
            {
                // With two or fewer literals, everything has bit length 1.
                for (var i = 0; i < count; i++) Codes[list[i].Literal] = new HCode { Code = (ushort)i, Len = 1 };
                return;
            }
            Array.Sort(list, 0, count, Comparer<LiteralNode>.Create(ByFreq));
            AssignEncodingAndSize(BitCounts(list, count, maxBits), list, count);
        }
    }

    private static ushort ReverseBits(ushort number, byte bitLength)
    {
        var x = (ushort)(number << (16 - bitLength));
        x = (ushort)(((x & 0x5555) << 1) | ((x >> 1) & 0x5555));
        x = (ushort)(((x & 0x3333) << 2) | ((x >> 2) & 0x3333));
        x = (ushort)(((x & 0x0f0f) << 4) | ((x >> 4) & 0x0f0f));
        return (ushort)((x << 8) | (x >> 8));
    }

    private static readonly HuffmanEncoder FixedLiteralEncoding = MakeFixedLiteral();
    private static readonly HuffmanEncoder FixedOffsetEncoding = MakeFixedOffset();

    private static HuffmanEncoder MakeFixedLiteral()
    {
        var h = new HuffmanEncoder(MaxNumLit);
        for (ushort ch = 0; ch < MaxNumLit; ch++)
        {
            ushort bits, size;
            if (ch < 144) (bits, size) = ((ushort)(ch + 48), 8);
            else if (ch < 256) (bits, size) = ((ushort)(ch + 400 - 144), 9);
            else if (ch < 280) (bits, size) = ((ushort)(ch - 256), 7);
            else (bits, size) = ((ushort)(ch + 192 - 280), 8);
            h.Codes[ch] = new HCode { Code = ReverseBits(bits, (byte)size), Len = size };
        }
        return h;
    }

    private static HuffmanEncoder MakeFixedOffset()
    {
        var h = new HuffmanEncoder(OffsetCodeCount);
        for (ushort ch = 0; ch < OffsetCodeCount; ch++) h.Codes[ch] = new HCode { Code = ReverseBits(ch, 5), Len = 5 };
        return h;
    }

    // ------------------------------------------------------------------------------------ bit writer

    private sealed class BitWriter(Stream output)
    {
        private ulong _bits;
        private int _nbits;
        private readonly int[] _literalFreq = new int[MaxNumLit];
        private readonly int[] _offsetFreq = new int[OffsetCodeCount];
        private readonly int[] _codegenFreq = new int[CodegenCodeCount];
        private readonly byte[] _codegen = new byte[MaxNumLit + OffsetCodeCount + 1];
        private readonly HuffmanEncoder _literalEncoding = new(MaxNumLit);
        private readonly HuffmanEncoder _offsetEncoding = new(OffsetCodeCount);
        private readonly HuffmanEncoder _codegenEncoding = new(CodegenCodeCount);

        private void WriteBits(int b, int nb)
        {
            _bits |= (ulong)(uint)b << _nbits;
            _nbits += nb;
            while (_nbits >= 8)
            {
                output.WriteByte((byte)_bits);
                _bits >>= 8;
                _nbits -= 8;
            }
        }

        private void WriteCode(HCode c) => WriteBits(c.Code, c.Len);

        private void Flush()
        {
            if (_nbits > 0) output.WriteByte((byte)_bits);
            _bits = 0;
            _nbits = 0;
        }

        public void WriteStoredHeader(int length, bool isEof)
        {
            WriteBits(isEof ? 1 : 0, 3);
            Flush();
            WriteBits(length, 16);
            WriteBits((ushort)~length, 16);
        }

        public void Finish(bool lastEmptyStored)
        {
            if (lastEmptyStored) WriteStoredHeader(0, true);
            Flush();
        }

        private void WriteBytes(ReadOnlySpan<byte> bytes)
        {
            if ((_nbits & 7) != 0) throw new InvalidOperationException("writeBytes with unfinished bits");
            Flush();
            output.Write(bytes);
        }

        private void GenerateCodegen(int numLiterals, int numOffsets, HuffmanEncoder litEnc, HuffmanEncoder offEnc)
        {
            Array.Clear(_codegenFreq);
            var codegen = _codegen;
            for (var i = 0; i < numLiterals; i++) codegen[i] = (byte)litEnc.Codes[i].Len;
            for (var i = 0; i < numOffsets; i++) codegen[numLiterals + i] = (byte)offEnc.Codes[i].Len;
            codegen[numLiterals + numOffsets] = BadCode;

            var size = codegen[0];
            var count = 1;
            var outIndex = 0;
            for (var inIndex = 1; size != BadCode; inIndex++)
            {
                var nextSize = codegen[inIndex];
                if (nextSize == size)
                {
                    count++;
                    continue;
                }
                if (size != 0)
                {
                    codegen[outIndex++] = size;
                    _codegenFreq[size]++;
                    count--;
                    while (count >= 3)
                    {
                        var n = Math.Min(6, count);
                        codegen[outIndex++] = 16;
                        codegen[outIndex++] = (byte)(n - 3);
                        _codegenFreq[16]++;
                        count -= n;
                    }
                }
                else
                {
                    while (count >= 11)
                    {
                        var n = Math.Min(138, count);
                        codegen[outIndex++] = 18;
                        codegen[outIndex++] = (byte)(n - 11);
                        _codegenFreq[18]++;
                        count -= n;
                    }
                    if (count >= 3)
                    {
                        codegen[outIndex++] = 17;
                        codegen[outIndex++] = (byte)(count - 3);
                        _codegenFreq[17]++;
                        count = 0;
                    }
                }
                count--;
                for (; count >= 0; count--)
                {
                    codegen[outIndex++] = size;
                    _codegenFreq[size]++;
                }
                size = nextSize;
                count = 1;
            }
            codegen[outIndex] = BadCode;
        }

        private (int Size, int NumCodegens) DynamicSize(HuffmanEncoder litEnc, HuffmanEncoder offEnc, int extraBits)
        {
            var numCodegens = _codegenFreq.Length;
            while (numCodegens > 4 && _codegenFreq[CodegenOrder[numCodegens - 1]] == 0) numCodegens--;
            var header = 3 + 5 + 5 + 4 + 3 * numCodegens + _codegenEncoding.BitLength(_codegenFreq)
                + _codegenFreq[16] * 2 + _codegenFreq[17] * 3 + _codegenFreq[18] * 7;
            return (header + litEnc.BitLength(_literalFreq) + offEnc.BitLength(_offsetFreq) + extraBits, numCodegens);
        }

        private int FixedSize(int extraBits) =>
            3 + FixedLiteralEncoding.BitLength(_literalFreq) + FixedOffsetEncoding.BitLength(_offsetFreq) + extraBits;

        private void WriteDynamicHeader(int numLiterals, int numOffsets, int numCodegens, bool isEof)
        {
            WriteBits(isEof ? 5 : 4, 3);
            WriteBits(numLiterals - 257, 5);
            WriteBits(numOffsets - 1, 5);
            WriteBits(numCodegens - 4, 4);
            for (var i = 0; i < numCodegens; i++) WriteBits(_codegenEncoding.Codes[CodegenOrder[i]].Len, 3);

            var at = 0;
            while (true)
            {
                int codeWord = _codegen[at++];
                if (codeWord == BadCode) break;
                WriteCode(_codegenEncoding.Codes[codeWord]);
                switch (codeWord)
                {
                    case 16: WriteBits(_codegen[at++], 2); break;
                    case 17: WriteBits(_codegen[at++], 3); break;
                    case 18: WriteBits(_codegen[at++], 7); break;
                }
            }
        }

        private (int NumLiterals, int NumOffsets) IndexTokens(uint[] tokens, int count)
        {
            Array.Clear(_literalFreq);
            Array.Clear(_offsetFreq);
            for (var i = 0; i < count; i++)
            {
                var t = tokens[i];
                if (t < MatchType)
                {
                    _literalFreq[t]++;
                    continue;
                }
                var length = (t - MatchType) >> (int)LengthShift;
                var offset = t & OffsetMask;
                _literalFreq[LengthCodesStart + LengthCode(length)]++;
                _offsetFreq[OffsetCode(offset)]++;
            }

            var numLiterals = _literalFreq.Length;
            while (_literalFreq[numLiterals - 1] == 0) numLiterals--;
            var numOffsets = _offsetFreq.Length;
            while (numOffsets > 0 && _offsetFreq[numOffsets - 1] == 0) numOffsets--;
            if (numOffsets == 0)
            {
                _offsetFreq[0] = 1;
                numOffsets = 1;
            }
            _literalEncoding.Generate(_literalFreq, 15);
            _offsetEncoding.Generate(_offsetFreq, 15);
            return (numLiterals, numOffsets);
        }

        private void WriteTokens(uint[] tokens, int count, HCode[] leCodes, HCode[] oeCodes)
        {
            for (var i = 0; i < count; i++)
            {
                var t = tokens[i];
                if (t < MatchType)
                {
                    WriteCode(leCodes[t]);
                    continue;
                }
                var length = (t - MatchType) >> (int)LengthShift;
                var lengthCode = LengthCode(length);
                WriteCode(leCodes[lengthCode + LengthCodesStart]);
                var extraLengthBits = LengthExtraBits[lengthCode];
                if (extraLengthBits > 0) WriteBits((int)(length - LengthBase[lengthCode]), extraLengthBits);

                var offset = t & OffsetMask;
                var offsetCode = OffsetCode(offset);
                WriteCode(oeCodes[offsetCode]);
                var extraOffsetBits = OffsetExtraBits[offsetCode];
                if (extraOffsetBits > 0) WriteBits((int)(offset - OffsetBase[offsetCode]), extraOffsetBits);
            }
        }

        /// <summary>The smallest of fixed, dynamic and stored encodings; <paramref name="input"/> null when the block's bytes are gone.</summary>
        public void WriteBlock(uint[] tokens, int count, bool eof, ReadOnlySpan<byte> input, bool hasInput)
        {
            tokens[count++] = EndBlockMarker;
            var (numLiterals, numOffsets) = IndexTokens(tokens, count);

            var extraBits = 0;
            var storable = hasInput && input.Length <= MaxStoreBlockSize;
            var storedSize = storable ? (input.Length + 5) * 8 : 0;
            if (storable)
            {
                for (var lengthCode = LengthCodesStart + 8; lengthCode < numLiterals; lengthCode++)
                    extraBits += _literalFreq[lengthCode] * LengthExtraBits[lengthCode - LengthCodesStart];
                for (var offsetCode = 4; offsetCode < numOffsets; offsetCode++)
                    extraBits += _offsetFreq[offsetCode] * OffsetExtraBits[offsetCode];
            }

            var literalEncoding = FixedLiteralEncoding;
            var offsetEncoding = FixedOffsetEncoding;
            var size = FixedSize(extraBits);

            GenerateCodegen(numLiterals, numOffsets, _literalEncoding, _offsetEncoding);
            _codegenEncoding.Generate(_codegenFreq, 7);
            var (dynamicSize, numCodegens) = DynamicSize(_literalEncoding, _offsetEncoding, extraBits);
            if (dynamicSize < size)
            {
                size = dynamicSize;
                literalEncoding = _literalEncoding;
                offsetEncoding = _offsetEncoding;
            }

            if (storable && storedSize < size)
            {
                WriteStoredHeader(input.Length, eof);
                WriteBytes(input);
                return;
            }

            if (literalEncoding == FixedLiteralEncoding) WriteBits(eof ? 3 : 2, 3);
            else WriteDynamicHeader(numLiterals, numOffsets, numCodegens, eof);
            WriteTokens(tokens, count, literalEncoding.Codes, offsetEncoding.Codes);
        }
    }

    // ------------------------------------------------------------------------------------ compressor

    private sealed class Compressor
    {
        private readonly BitWriter _w;
        private readonly int _good, _lazy, _nice, _chain, _fastSkip;

        private int _index, _windowEnd, _blockStart;
        private readonly byte[] _window = new byte[2 * WindowSize];
        private bool _byteAvailable, _sync;
        private readonly uint[] _tokens = new uint[MaxFlateBlockTokens + 1];
        private int _tokenCount;
        private int _length = MinMatchLength - 1, _offset, _maxInsertIndex;
        private int _chainHead = -1;
        private readonly uint[] _hashHead = new uint[HashSize];
        private readonly uint[] _hashPrev = new uint[WindowSize];
        private int _hashOffset = 1;

        public Compressor(Stream output, int level)
        {
            _w = new BitWriter(output);
            (_good, _lazy, _nice, _chain, _fastSkip) = Levels[level - 2];
        }

        public void Write(ReadOnlySpan<byte> b)
        {
            while (b.Length > 0)
            {
                Deflate();
                b = b[Fill(b)..];
            }
        }

        public void Close()
        {
            _sync = true;
            Deflate();
            _w.Finish(lastEmptyStored: true);
        }

        private int Fill(ReadOnlySpan<byte> b)
        {
            if (_index >= 2 * WindowSize - (MinMatchLength + MaxMatchLength))
            {
                // shift the window by WindowSize
                Array.Copy(_window, WindowSize, _window, 0, WindowSize);
                _index -= WindowSize;
                _windowEnd -= WindowSize;
                _blockStart = _blockStart >= WindowSize ? _blockStart - WindowSize : int.MaxValue;
                _hashOffset += WindowSize;
                if (_hashOffset > MaxHashOffset)
                {
                    var delta = _hashOffset - 1;
                    _hashOffset -= delta;
                    _chainHead -= delta;
                    for (var i = 0; i < _hashPrev.Length; i++) _hashPrev[i] = _hashPrev[i] > delta ? (uint)(_hashPrev[i] - delta) : 0;
                    for (var i = 0; i < _hashHead.Length; i++) _hashHead[i] = _hashHead[i] > delta ? (uint)(_hashHead[i] - delta) : 0;
                }
            }
            var n = Math.Min(b.Length, _window.Length - _windowEnd);
            b[..n].CopyTo(_window.AsSpan(_windowEnd));
            _windowEnd += n;
            return n;
        }

        private void WriteBlock(int index)
        {
            if (index <= 0) return;
            var has = _blockStart <= index;
            var window = has ? _window.AsSpan(_blockStart, index - _blockStart) : default;
            _blockStart = index;
            _w.WriteBlock(_tokens, _tokenCount, false, window, has);
        }

        private static uint Hash4(byte[] b, int at) =>
            ((uint)b[at + 3] | (uint)b[at + 2] << 8 | (uint)b[at + 1] << 16 | (uint)b[at] << 24) * HashMul >> (32 - HashBits);

        private (int Length, int Offset, bool Ok) FindMatch(int pos, int prevHead, int prevLength, int lookahead)
        {
            var minMatchLook = Math.Min(MaxMatchLength, lookahead);
            var nice = minMatchLook;
            if (_nice < nice) nice = _nice;

            var tries = _chain;
            var length = prevLength;
            if (length >= _good) tries >>= 2;

            var wEnd = _window[pos + length];
            var minIndex = pos - WindowSize;
            var offset = 0;
            var ok = false;

            for (var i = prevHead; tries > 0; tries--)
            {
                if (wEnd == _window[i + length])
                {
                    var n = _window.AsSpan(i, minMatchLook).CommonPrefixLength(_window.AsSpan(pos, minMatchLook));
                    if (n > length && (n > MinMatchLength || pos - i <= 4096))
                    {
                        length = n;
                        offset = pos - i;
                        ok = true;
                        if (n >= nice) break;
                        wEnd = _window[pos + n];
                    }
                }
                if (i == minIndex) break;
                i = (int)_hashPrev[i & WindowMask] - _hashOffset;
                if (i < minIndex || i < 0) break;
            }
            return (length, offset, ok);
        }

        private void Deflate()
        {
            if (_windowEnd - _index < MinMatchLength + MaxMatchLength && !_sync) return;
            _maxInsertIndex = _windowEnd - (MinMatchLength - 1);

            while (true)
            {
                var lookahead = _windowEnd - _index;
                if (lookahead < MinMatchLength + MaxMatchLength)
                {
                    if (!_sync) break;
                    if (lookahead == 0)
                    {
                        if (_byteAvailable)
                        {
                            _tokens[_tokenCount++] = _window[_index - 1];
                            _byteAvailable = false;
                        }
                        if (_tokenCount > 0)
                        {
                            WriteBlock(_index);
                            _tokenCount = 0;
                        }
                        break;
                    }
                }
                if (_index < _maxInsertIndex)
                {
                    var hash = Hash4(_window, _index);
                    _chainHead = (int)_hashHead[hash & HashMask];
                    _hashPrev[_index & WindowMask] = (uint)_chainHead;
                    _hashHead[hash & HashMask] = (uint)(_index + _hashOffset);
                }
                var prevLength = _length;
                var prevOffset = _offset;
                _length = MinMatchLength - 1;
                _offset = 0;
                var minIndex = Math.Max(0, _index - WindowSize);

                if (_chainHead - _hashOffset >= minIndex
                    && ((_fastSkip != SkipNever && lookahead > MinMatchLength - 1)
                        || (_fastSkip == SkipNever && lookahead > prevLength && prevLength < _lazy)))
                {
                    var (newLength, newOffset, ok) = FindMatch(_index, _chainHead - _hashOffset, MinMatchLength - 1, lookahead);
                    if (ok)
                    {
                        _length = newLength;
                        _offset = newOffset;
                    }
                }
                if ((_fastSkip != SkipNever && _length >= MinMatchLength)
                    || (_fastSkip == SkipNever && prevLength >= MinMatchLength && _length <= prevLength))
                {
                    // A match at the previous step that the current one does not beat: write the previous one.
                    _tokens[_tokenCount++] = _fastSkip != SkipNever
                        ? MatchToken((uint)(_length - BaseMatchLength), (uint)(_offset - BaseMatchOffset))
                        : MatchToken((uint)(prevLength - BaseMatchLength), (uint)(prevOffset - BaseMatchOffset));

                    if (_length <= _fastSkip)
                    {
                        var newIndex = _fastSkip != SkipNever ? _index + _length : _index + prevLength - 1;
                        var index = _index;
                        for (index++; index < newIndex; index++)
                        {
                            if (index < _maxInsertIndex)
                            {
                                var hash = Hash4(_window, index);
                                _hashPrev[index & WindowMask] = _hashHead[hash & HashMask];
                                _hashHead[hash & HashMask] = (uint)(index + _hashOffset);
                            }
                        }
                        _index = index;
                        if (_fastSkip == SkipNever)
                        {
                            _byteAvailable = false;
                            _length = MinMatchLength - 1;
                        }
                    }
                    else
                    {
                        _index += _length;
                    }
                    if (_tokenCount == MaxFlateBlockTokens)
                    {
                        WriteBlock(_index);
                        _tokenCount = 0;
                    }
                }
                else
                {
                    if (_fastSkip != SkipNever || _byteAvailable)
                    {
                        var i = _fastSkip != SkipNever ? _index : _index - 1;
                        _tokens[_tokenCount++] = _window[i];
                        if (_tokenCount == MaxFlateBlockTokens)
                        {
                            WriteBlock(i + 1);
                            _tokenCount = 0;
                        }
                    }
                    _index++;
                    if (_fastSkip == SkipNever) _byteAvailable = true;
                }
            }
        }

        private static uint MatchToken(uint xlength, uint xoffset) => MatchType + (xlength << (int)LengthShift) + xoffset;
    }

    // ============================================================================================ decompress

    /// <summary>
    /// Inflates the raw DEFLATE stream that starts at <paramref name="start"/>, appending to <paramref name="output"/>
    /// at most <paramref name="maxBytes"/> bytes in all (the output's own length counts), and returns the index of the
    /// first byte after the stream. Refuses what Go's flate reader refuses (<see cref="InvalidDataException"/>): a
    /// reserved block type, an over-subscribed or incomplete code (but a lone one-bit code), a distance before the
    /// start of the stream, a cut-off stream.
    /// </summary>
    public static int Inflate(byte[] src, int start, MemoryStream output, int maxBytes)
    {
        var inflater = new Inflater(src, start, output, maxBytes);
        inflater.Run();
        return inflater.Position;
    }

    private static readonly int[] LengthBaseTable =
        [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];

    private static readonly int[] LengthExtra =
        [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];

    private static readonly Huffman FixedLiteralDecoder = Huffman.Build(FixedLiteralLengths(), 0, 288)!;

    private static int[] FixedLiteralLengths()
    {
        var lengths = new int[288];
        for (var i = 0; i < 288; i++) lengths[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        return lengths;
    }

    /// <summary>Canonical Huffman decoding table. An empty table is valid and fails when used, as in Go.</summary>
    private sealed class Huffman
    {
        public readonly int[] Count = new int[16];
        public int[] Symbol = [];

        /// <summary>Null when Go's decoder refuses the lengths: not a complete code, except a single code of length 1.</summary>
        public static Huffman? Build(int[] lengths, int offset, int n)
        {
            var h = new Huffman();
            int min = 0, max = 0;
            for (var i = 0; i < n; i++)
            {
                var len = lengths[offset + i];
                if (len == 0) continue;
                if (min == 0 || len < min) min = len;
                if (len > max) max = len;
                h.Count[len]++;
            }
            if (max == 0) return h;

            var code = 0;
            for (var len = min; len <= max; len++)
            {
                code <<= 1;
                code += h.Count[len];
            }
            if (code != 1 << max && !(code == 1 && max == 1)) return null;

            var offsets = new int[17];
            for (var len = 1; len < 16; len++) offsets[len + 1] = offsets[len] + h.Count[len];
            h.Symbol = new int[offsets[16]];
            for (var i = 0; i < n; i++)
            {
                if (lengths[offset + i] != 0) h.Symbol[offsets[lengths[offset + i]]++] = i;
            }
            return h;
        }
    }

    private sealed class Inflater(byte[] src, int start, MemoryStream output, int maxBytes)
    {
        private int _pos = start;
        private int _bitBuf, _bitCount;
        private readonly long _limit = maxBytes;
        private readonly long _streamStart = output.Length;
        private byte[] _history = new byte[1 << 16];

        public int Position => _pos;

        private static InvalidDataException Corrupt() => new("flate: corrupt input");
        private static InvalidDataException Eof() => new("unexpected EOF");

        private int Bit()
        {
            if (_bitCount == 0)
            {
                if (_pos >= src.Length) throw Eof();
                _bitBuf = src[_pos++];
                _bitCount = 8;
            }
            var bit = _bitBuf & 1;
            _bitBuf >>= 1;
            _bitCount--;
            return bit;
        }

        private int Bits(int n)
        {
            var value = 0;
            for (var i = 0; i < n; i++) value |= Bit() << i;
            return value;
        }

        private int Symbol(Huffman h)
        {
            int code = 0, first = 0, index = 0;
            for (var len = 1; len < 16; len++)
            {
                code |= Bit();
                var count = h.Count[len];
                if (code - count < first) return h.Symbol[index + (code - first)];
                index += count;
                first += count;
                first <<= 1;
                code <<= 1;
            }
            throw Corrupt();
        }

        public void Run()
        {
            bool final;
            do
            {
                final = Bit() == 1;
                switch (Bits(2))
                {
                    case 0: Stored(); break;
                    case 1: Codes(FixedLiteralDecoder, null); break;
                    case 2: Dynamic(); break;
                    default: throw Corrupt();
                }
            }
            while (!final);
        }

        private void Stored()
        {
            _bitCount = 0;
            if (src.Length - _pos < 4) throw Eof();
            int n = src[_pos] | src[_pos + 1] << 8, nn = src[_pos + 2] | src[_pos + 3] << 8;
            _pos += 4;
            if ((ushort)nn != (ushort)~n) throw Corrupt();
            if (src.Length - _pos < n) throw Eof();
            Emit(src.AsSpan(_pos, n));
            _pos += n;
        }

        private void Dynamic()
        {
            var nlit = Bits(5) + 257;
            if (nlit > MaxNumLit) throw Corrupt();
            var ndist = Bits(5) + 1;
            if (ndist > OffsetCodeCount) throw Corrupt();
            var nclen = Bits(4) + 4;

            var codebits = new int[CodegenCodeCount];
            for (var i = 0; i < nclen; i++) codebits[CodegenOrder[i]] = Bits(3);
            var lengthCode = Huffman.Build(codebits, 0, CodegenCodeCount) ?? throw Corrupt();

            var bits = new int[MaxNumLit + OffsetCodeCount];
            for (int i = 0, n = nlit + ndist; i < n;)
            {
                var x = Symbol(lengthCode);
                if (x < 16)
                {
                    bits[i++] = x;
                    continue;
                }
                int rep, value;
                switch (x)
                {
                    case 16:
                        if (i == 0) throw Corrupt();
                        rep = 3 + Bits(2);
                        value = bits[i - 1];
                        break;
                    case 17:
                        rep = 3 + Bits(3);
                        value = 0;
                        break;
                    default:
                        rep = 11 + Bits(7);
                        value = 0;
                        break;
                }
                if (i + rep > n) throw Corrupt();
                for (var j = 0; j < rep; j++) bits[i++] = value;
            }

            var literals = Huffman.Build(bits, 0, nlit) ?? throw Corrupt();
            var distances = Huffman.Build(bits, nlit, ndist) ?? throw Corrupt();
            Codes(literals, distances);
        }

        // distances null: the fixed code, five bits, most significant first.
        private void Codes(Huffman literals, Huffman? distances)
        {
            while (true)
            {
                var v = Symbol(literals);
                if (v < 256)
                {
                    Emit((byte)v);
                    continue;
                }
                if (v == 256) return;
                if (v >= MaxNumLit) throw Corrupt();
                var length = LengthBaseTable[v - 257] + Bits(LengthExtra[v - 257]);

                int dist;
                if (distances == null)
                {
                    dist = 0;
                    for (var i = 0; i < 5; i++) dist = dist << 1 | Bit();
                }
                else
                {
                    dist = Symbol(distances);
                }
                if (dist >= OffsetCodeCount) throw Corrupt();
                if (dist >= 4)
                {
                    var nb = (dist - 2) >> 1;
                    dist = (1 << (nb + 1)) + 1 + (((dist & 1) << nb) | Bits(nb));
                }
                else
                {
                    dist++;
                }
                if (dist > output.Length - _streamStart) throw Corrupt();
                Copy(dist, length);
            }
        }

        private void Emit(ReadOnlySpan<byte> bytes)
        {
            if (output.Length + bytes.Length > _limit) throw new InvalidDataException($"gzip data inflates past {maxBytes} bytes");
            output.Write(bytes);
        }

        private void Emit(byte b)
        {
            if (output.Length + 1 > _limit) throw new InvalidDataException($"gzip data inflates past {maxBytes} bytes");
            output.WriteByte(b);
        }

        // An overlapping copy repeats the last <dist> bytes; MemoryStream cannot be read while it is written to.
        private void Copy(int dist, int length)
        {
            if (output.Length + length > _limit) throw new InvalidDataException($"gzip data inflates past {maxBytes} bytes");
            var buffer = output.GetBuffer();
            var from = (int)output.Length - dist;
            if (_history.Length < length) _history = new byte[length];
            for (var i = 0; i < length; i++) _history[i] = buffer[from + i % dist];
            output.Write(_history, 0, length);
        }
    }
}
