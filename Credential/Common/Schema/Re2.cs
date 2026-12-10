using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Schema;

/// <summary>
/// Go regexp (RE2) syntax for schema <c>pattern</c>, <c>patternProperties</c> and <c>format: regex</c>. The pattern
/// is parsed the way regexp/syntax does (same accepted and refused syntax, escapes, flags, classes and limits) and
/// written out as an equivalent .NET pattern that runs with RegexOptions.NonBacktracking, so matching stays linear
/// as in Go. Matching is by code point, as in Go: .NET reads UTF-16, so the subject is first rewritten with every
/// character beyond U+FFFF replaced by one placeholder char (U+D800 + n) naming which stretch of the plane it falls
/// in, the stretches being cut at every boundary the pattern's classes have. Known limit: .NET refuses to build a
/// pattern it estimates above its automaton size limit, raised here to about Go's.
/// </summary>
internal static partial class Re2
{
    private const string ThresholdKey = "REGEX_NONBACKTRACKING_MAX_AUTOMATA_SIZE";

    static Re2()
    {
        // .NET refuses a NonBacktracking pattern it estimates above 1000 nodes, so a{1000}, which Go takes, fails. Go's
        // own limit is about 3.3M instructions.
        if (AppContext.GetData(ThresholdKey) is null)
        {
            AppContext.SetData(ThresholdKey, 3_300_000);
        }
    }

    /// <summary>A compiled pattern; <see cref="IsMatch"/> is Go's regexp.MatchString.</summary>
    internal sealed class Compiled
    {
        private readonly Regex _regex;
        private readonly int[] _cuts;
        private readonly Lazy<Regex>? _exact; // \b and \B as Go has them (ASCII word characters), for a non-ASCII subject

        internal Compiled(Regex regex, int[] cuts, Lazy<Regex>? exact)
        {
            (_regex, _cuts, _exact) = (regex, cuts, exact);
        }

        public bool IsMatch(string input)
        {
            var subject = Subject(input, _cuts);
            if (_exact != null && subject.Any(c => c >= 0x80 && !char.IsSurrogate(c)))
            {
                // .NET's \b means Unicode word characters; the backtracking engine is the only one with lookarounds.
                try
                {
                    return _exact.Value.IsMatch(subject);
                }
                catch (RegexMatchTimeoutException)
                {
                    throw new InvalidOperationException("regexp match timed out");
                }
            }
            return _regex.IsMatch(subject);
        }
    }

    /// <summary>Go regexp.Compile. Throws <see cref="ArgumentException"/> for what Go refuses.</summary>
    public static Compiled Compile(string pattern)
    {
        var (root, usesBoundary) = Parse(pattern);
        var cuts = new SortedSet<int> { 0x10000, 0x110000 };
        Collect(root, cuts);
        if (cuts.Count - 1 > 0x800)
        {
            throw Bad("expression too large", pattern);
        }
        var cutArray = cuts.ToArray();
        try
        {
            var regex = new Regex(EmitAll(root, cutArray, exact: false), RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
            var exact = usesBoundary
                ? new Lazy<Regex>(() => new Regex(EmitAll(root, cutArray, exact: true), RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2)))
                : null;
            return new Compiled(regex, cutArray, exact);
        }
        catch (NotSupportedException e)
        {
            throw Bad("expression too large", e.Message);
        }
    }

    /// <summary>The subject as the compiled pattern sees it (see the type comment).</summary>
    private static string Subject(string s, int[] cuts)
    {
        StringBuilder? sb = null;
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                sb ??= new StringBuilder(s[..i]);
                sb.Append((char)(0xD800 + Stretch(cuts, char.ConvertToUtf32(c, s[i + 1]))));
                i++;
            }
            else if (char.IsSurrogate(c))
            {
                sb ??= new StringBuilder(s[..i]);
                sb.Append('\uFFFD'); // Go reads a bad byte as U+FFFD
            }
            else
            {
                sb?.Append(c);
            }
        }
        return sb?.ToString() ?? s;
    }

    private static int Stretch(int[] cuts, int rune)
    {
        var at = Array.BinarySearch(cuts, rune);
        return at >= 0 ? at : ~at - 1;
    }

    // ---------------------------------------------------------------------------------------- parse tree

    private const int MaxRune = 0x10FFFF;
    private const int MaxHeight = 1000;

    private abstract class Node
    {
        public int Height = 1;
    }

    private sealed class Lit(int rune, bool fold) : Node
    {
        public readonly int Rune = rune;
        public readonly bool Fold = fold;
    }

    private sealed class Class(List<(int Lo, int Hi)> ranges) : Node
    {
        public readonly List<(int Lo, int Hi)> Ranges = ranges;
    }

    private sealed class Raw(string text) : Node // an empty-width assertion
    {
        public readonly string Text = text;
    }

    private sealed class Boundary(bool negated) : Node // \b or \B
    {
        public readonly bool Negated = negated;
    }

    private sealed class Group(Node sub, bool capture) : Node
    {
        public readonly Node Sub = sub;
        public readonly bool Capture = capture;
        public readonly int Own = capture ? 1 : 0;
    }

    private sealed class Repeat(Node sub, int min, int max, bool counted) : Node
    {
        public readonly Node Sub = sub;
        public readonly int Min = min;
        public readonly int Max = max; // -1: no upper bound
        public readonly bool Counted = counted; // {n,m}, as against * + ?
    }

    private sealed class Seq(List<Node> items, bool alternation) : Node
    {
        public readonly List<Node> Items = items;
        public readonly bool Alternation = alternation;
    }

    private static Node Wrap(Node n, Node? child, int add)
    {
        n.Height = (child?.Height ?? 0) + add;
        return n;
    }

    private static Node Join(List<Node> items, bool alternation)
    {
        if (items.Count == 1)
        {
            return items[0];
        }
        var seq = new Seq(items, alternation) { Height = 1 + (items.Count == 0 ? 0 : items.Max(i => i.Height)) };
        return seq;
    }

    private sealed class Frame(bool capture, bool fold, bool multi, bool dotNl)
    {
        public readonly List<Node> Alternatives = [];
        public List<Node> Current = [];
        public readonly bool Capture = capture;
        public readonly bool Fold = fold, Multi = multi, DotNl = dotNl; // the flags to restore at ")"
    }

    private static ArgumentException Bad(string code, string where) => new($"error parsing regexp: {code}: `{where}`");

    // ---------------------------------------------------------------------------------------- parser

    private static (Node Root, bool UsesBoundary) Parse(string pattern)
    {
        var s = Runes(pattern);
        var frames = new List<Frame> { new(false, false, false, false) };
        bool fold = false, multi = false, dotNl = false;
        var lastRepeat = false;
        var i = 0;

        void Add(Node n) => frames[^1].Current.Add(n);
        void AddLiteral(int r) => Add(new Lit(r, fold));

        while (i < s.Length)
        {
            var repeated = false;
            var c = s[i];
            switch (c)
            {
                case '(':
                    if (i + 1 < s.Length && s[i + 1] == '?')
                    {
                        i = PerlFlags(s, i, frames, ref fold, ref multi, ref dotNl);
                        break;
                    }
                    frames.Add(new Frame(true, fold, multi, dotNl));
                    i++;
                    break;
                case '|':
                    frames[^1].Alternatives.Add(Join(frames[^1].Current, false));
                    frames[^1].Current = [];
                    i++;
                    break;
                case ')':
                {
                    if (frames.Count == 1)
                    {
                        throw Bad("unexpected )", pattern);
                    }
                    var top = frames[^1];
                    frames.RemoveAt(frames.Count - 1);
                    top.Alternatives.Add(Join(top.Current, false));
                    var body = Join(top.Alternatives, true);
                    fold = top.Fold;
                    multi = top.Multi;
                    dotNl = top.DotNl;
                    var node = new Group(body, top.Capture);
                    Add(Wrap(node, body, node.Own));
                    i++;
                    break;
                }
                case '^':
                    Add(new Raw(multi ? "(?m:^)" : @"\A"));
                    i++;
                    break;
                case '$':
                    Add(new Raw(multi ? "(?m:$)" : @"\z"));
                    i++;
                    break;
                case '.':
                    Add(new Class(Clean(dotNl ? [(0, MaxRune)] : [(0, '\n' - 1), ('\n' + 1, MaxRune)])));
                    i++;
                    break;
                case '[':
                    i = ParseClass(s, i, fold, pattern, out var cls);
                    Add(cls);
                    break;
                case '*' or '+' or '?':
                {
                    var (min, max) = c == '*' ? (0, -1) : c == '+' ? (1, -1) : (0, 1);
                    i = ApplyRepeat(s, i + 1, frames, lastRepeat, min, max, counted: false, pattern, ((char)c).ToString());
                    repeated = true;
                    break;
                }
                case '{':
                {
                    if (!ParseRepeat(s, i, out var min, out var max, out var after))
                    {
                        AddLiteral('{');
                        i++;
                        break;
                    }
                    var text = Text(s, i, after);
                    if (min < 0 || min > 1000 || max > 1000 || (max >= 0 && min > max))
                    {
                        throw Bad("invalid repeat count", text);
                    }
                    i = ApplyRepeat(s, after, frames, lastRepeat, min, max, counted: true, pattern, text);
                    repeated = true;
                    break;
                }
                case '\\':
                    i = Escape(s, i, frames, fold, pattern);
                    break;
                default:
                    AddLiteral(c);
                    i++;
                    break;
            }
            lastRepeat = repeated;
        }

        if (frames.Count != 1)
        {
            throw Bad("missing closing )", pattern);
        }
        frames[0].Alternatives.Add(Join(frames[0].Current, false));
        var root = Join(frames[0].Alternatives, true);
        if (root.Height > MaxHeight)
        {
            throw Bad("expression nests too deeply", pattern);
        }
        return (root, UsesBoundary(root));
    }

    private static bool UsesBoundary(Node node) => node switch
    {
        Boundary => true,
        Group g => UsesBoundary(g.Sub),
        Repeat r => UsesBoundary(r.Sub),
        Seq q => q.Items.Any(UsesBoundary),
        _ => false,
    };

    private static string Text(int[] s, int from, int to) => string.Concat(s[from..to].Select(r => char.ConvertFromUtf32(r)));

    private static int ApplyRepeat(int[] s, int next, List<Frame> frames, bool lastRepeat, int min, int max, bool counted,
        string pattern, string operatorText)
    {
        if (next < s.Length && s[next] == '?')
        {
            next++; // non-greedy: the same set of matches
        }
        if (lastRepeat)
        {
            throw Bad("invalid nested repetition operator", operatorText);
        }
        var frame = frames[^1];
        if (frame.Current.Count == 0)
        {
            throw Bad("missing argument to repetition operator", operatorText);
        }
        var sub = frame.Current[^1];
        var node = new Repeat(sub, min, max, counted);
        frame.Current[^1] = Wrap(node, sub, 1);
        if (node.Height > MaxHeight)
        {
            throw Bad("expression nests too deeply", pattern);
        }
        if (counted && (min >= 2 || max >= 2) && !RepeatIsValid(node, 1000))
        {
            throw Bad("invalid repeat count", operatorText);
        }
        return next;
    }

    // Go repeatIsValid: nested counted repeats may not multiply beyond 1000 copies.
    private static bool RepeatIsValid(Node node, int n)
    {
        if (node is Repeat { Counted: true } r)
        {
            var m = r.Max;
            if (m == 0)
            {
                return true;
            }
            if (m < 0)
            {
                m = r.Min;
            }
            if (m > n)
            {
                return false;
            }
            if (m > 0)
            {
                n /= m;
            }
        }
        return node switch
        {
            Repeat r2 => RepeatIsValid(r2.Sub, n),
            Group g => RepeatIsValid(g.Sub, n),
            Seq q => q.Items.All(item => RepeatIsValid(item, n)),
            _ => true,
        };
    }

    private static bool ParseRepeat(int[] s, int at, out int min, out int max, out int after)
    {
        (min, max, after) = (0, 0, at);
        var i = at + 1;
        if (!ParseInt(s, ref i, out min) || i >= s.Length)
        {
            return false;
        }
        if (s[i] != ',')
        {
            max = min;
        }
        else
        {
            i++;
            if (i >= s.Length)
            {
                return false;
            }
            if (s[i] == '}')
            {
                max = -1;
            }
            else if (!ParseInt(s, ref i, out max))
            {
                return false;
            }
            else if (max < 0)
            {
                min = -1;
            }
        }
        if (i >= s.Length || s[i] != '}')
        {
            return false;
        }
        after = i + 1;
        return true;
    }

    // Go parseInt: no leading zeros; a number of 1e8 or more is -1.
    private static bool ParseInt(int[] s, ref int i, out int n)
    {
        n = 0;
        if (i >= s.Length || s[i] < '0' || s[i] > '9' || (i + 1 < s.Length && s[i] == '0' && s[i + 1] >= '0' && s[i + 1] <= '9'))
        {
            return false;
        }
        var big = false;
        for (; i < s.Length && s[i] >= '0' && s[i] <= '9'; i++)
        {
            if (n >= 100_000_000)
            {
                big = true;
            }
            else
            {
                n = n * 10 + (s[i] - '0');
            }
        }
        if (big)
        {
            n = -1;
        }
        return true;
    }

    // (?flags), (?flags:...), (?P<name>...) and (?<name>...), Go parsePerlFlags. Returns the index after what it read.
    private static int PerlFlags(int[] s, int at, List<Frame> frames, ref bool fold, ref bool multi, ref bool dotNl)
    {
        var startsWithP = s.Length - at > 4 && s[at + 2] == 'P' && s[at + 3] == '<';
        var startsWithName = s.Length - at > 3 && s[at + 2] == '<';
        if (startsWithP || startsWithName)
        {
            var end = Array.IndexOf(s, '>', at);
            if (end < 0)
            {
                throw Bad("invalid named capture", Text(s, at, s.Length));
            }
            var nameStart = at + (startsWithName ? 3 : 4);
            var name = s[nameStart..end];
            if (name.Length == 0 || name.Any(r => r != '_' && !IsAlnum(r)))
            {
                throw Bad("invalid named capture", Text(s, at, end + 1));
            }
            frames.Add(new Frame(true, fold, multi, dotNl));
            return end + 1;
        }

        bool f = fold, m = multi, d = dotNl;
        var negative = false;
        var sawFlag = false;
        for (var i = at + 2; i < s.Length; i++)
        {
            switch (s[i])
            {
                case 'i': f = !negative; sawFlag = true; continue;
                case 'm': m = !negative; sawFlag = true; continue;
                case 's': d = !negative; sawFlag = true; continue;
                case 'U': sawFlag = true; continue; // greediness: the same set of matches
                case '-':
                    if (negative)
                    {
                        goto invalid;
                    }
                    negative = true;
                    sawFlag = false;
                    continue;
                case ':' or ')':
                    if (negative && !sawFlag)
                    {
                        goto invalid;
                    }
                    if (s[i] == ':')
                    {
                        frames.Add(new Frame(false, fold, multi, dotNl));
                    }
                    (fold, multi, dotNl) = (f, m, d);
                    return i + 1;
                default:
                    goto invalid;
            }
        }
    invalid:
        throw Bad("invalid or unsupported Perl syntax", Text(s, at, Math.Min(s.Length, at + 3)));
    }

    // A backslash outside a class: assertions, \Q..\E, class escapes, single characters. Returns the next index.
    private static int Escape(int[] s, int at, List<Frame> frames, bool fold, string pattern)
    {
        void Add(Node n) => frames[^1].Current.Add(n);
        if (at + 1 < s.Length)
        {
            switch (s[at + 1])
            {
                case 'A': Add(new Raw(@"\A")); return at + 2;
                case 'b': Add(new Boundary(false)); return at + 2;
                case 'B': Add(new Boundary(true)); return at + 2;
                case 'z': Add(new Raw(@"\z")); return at + 2;
                case 'C': throw Bad("invalid escape sequence", @"\C");
                case 'Q':
                {
                    var i = at + 2;
                    for (; i < s.Length && !(s[i] == '\\' && i + 1 < s.Length && s[i + 1] == 'E'); i++)
                    {
                        Add(new Lit(s[i], fold));
                    }
                    return Math.Min(s.Length, i + 2);
                }
            }
            var members = new List<(int, int)>();
            var next = UnicodeClass(s, at, fold, members);
            if (next < 0)
            {
                next = PerlClass(s, at, fold, members);
            }
            if (next >= 0)
            {
                Add(new Class(Clean(members)));
                return next;
            }
        }
        var rune = ParseEscape(s, at, out var after);
        Add(new Lit(rune, fold));
        return after;
    }

    private static bool IsAlnum(int r) => r is (>= '0' and <= '9') or (>= 'A' and <= 'Z') or (>= 'a' and <= 'z');

    private static int Unhex(int r) => r switch
    {
        >= '0' and <= '9' => r - '0',
        >= 'a' and <= 'f' => r - 'a' + 10,
        >= 'A' and <= 'F' => r - 'A' + 10,
        _ => -1,
    };

    // Go parseEscape: s[at] is the backslash. Returns the rune and the index after it.
    private static int ParseEscape(int[] s, int at, out int after)
    {
        var start = at;
        at++;
        if (at >= s.Length)
        {
            throw Bad("trailing backslash at end of expression", "");
        }
        var c = s[at++];
        switch (c)
        {
            case >= '1' and <= '7' when at >= s.Length || s[at] < '0' || s[at] > '7':
                break; // a single non-zero digit would be a backreference
            case >= '0' and <= '7':
            {
                var r = c - '0';
                for (var n = 1; n < 3 && at < s.Length && s[at] >= '0' && s[at] <= '7'; n++)
                {
                    r = r * 8 + s[at++] - '0';
                }
                after = at;
                return r;
            }
            case 'x':
            {
                if (at >= s.Length)
                {
                    break;
                }
                c = s[at++];
                if (c == '{')
                {
                    int nhex = 0, r = 0;
                    while (true)
                    {
                        if (at >= s.Length)
                        {
                            goto invalid;
                        }
                        c = s[at++];
                        if (c == '}')
                        {
                            break;
                        }
                        var v = Unhex(c);
                        if (v < 0)
                        {
                            goto invalid;
                        }
                        r = r * 16 + v;
                        if (r > MaxRune)
                        {
                            goto invalid;
                        }
                        nhex++;
                    }
                    if (nhex == 0)
                    {
                        goto invalid;
                    }
                    after = at;
                    return r;
                }
                if (at >= s.Length)
                {
                    break;
                }
                var x = Unhex(c);
                var y = Unhex(s[at++]);
                if (x < 0 || y < 0)
                {
                    break;
                }
                after = at;
                return x * 16 + y;
            }
            case 'a': after = at; return 7;
            case 'f': after = at; return 12;
            case 'n': after = at; return 10;
            case 'r': after = at; return 13;
            case 't': after = at; return 9;
            case 'v': after = at; return 11;
            default:
                if (c < 0x80 && !IsAlnum(c))
                {
                    after = at; // an escaped punctuation character is itself
                    return c;
                }
                break;
        }
    invalid:
        throw Bad("invalid escape sequence", Text(s, start, Math.Min(at, s.Length)));
    }

    // ---------------------------------------------------------------------------------------- classes

    // [...] from s[at]. Go parseClass: ClassNL is on, so a negated class matches a newline.
    private static int ParseClass(int[] s, int at, bool fold, string pattern, out Class result)
    {
        var members = new List<(int Lo, int Hi)>();
        var i = at + 1;
        var negate = false;
        if (i < s.Length && s[i] == '^')
        {
            negate = true;
            i++;
        }
        var first = true;
        while (i >= s.Length || s[i] != ']' || first)
        {
            first = false;
            if (i >= s.Length)
            {
                throw Bad("missing closing ]", Text(s, at, s.Length));
            }
            if (i + 2 < s.Length && s[i] == '[' && s[i + 1] == ':')
            {
                var named = NamedClass(s, i, fold, members);
                if (named >= 0)
                {
                    i = named;
                    continue;
                }
            }
            var next = UnicodeClass(s, i, fold, members);
            if (next < 0)
            {
                next = PerlClass(s, i, fold, members);
            }
            if (next >= 0)
            {
                i = next;
                continue;
            }
            var rangeStart = i;
            var lo = ClassChar(s, ref i, at);
            var hi = lo;
            if (i + 1 < s.Length && s[i] == '-' && s[i + 1] != ']')
            {
                i++;
                hi = ClassChar(s, ref i, at);
                if (hi < lo)
                {
                    throw Bad("invalid character class range", Text(s, rangeStart, i));
                }
            }
            members.AddRange(fold ? FoldClass([(lo, hi)]) : [(lo, hi)]);
        }
        var cleaned = Clean(members);
        result = new Class(negate ? Negate(cleaned) : cleaned);
        return i + 1;
    }

    private static int ClassChar(int[] s, ref int i, int classStart)
    {
        if (i >= s.Length)
        {
            throw Bad("missing closing ]", Text(s, classStart, s.Length));
        }
        if (s[i] == '\\')
        {
            var r = ParseEscape(s, i, out var after);
            i = after;
            return r;
        }
        return s[i++];
    }

    private static readonly Dictionary<string, (int Sign, (int, int)[] Ranges)> PerlGroups = new()
    {
        [@"\d"] = (1, [('0', '9')]),
        [@"\D"] = (-1, [('0', '9')]),
        [@"\s"] = (1, [('\t', '\n'), ('\f', '\r'), (' ', ' ')]),
        [@"\S"] = (-1, [('\t', '\n'), ('\f', '\r'), (' ', ' ')]),
        [@"\w"] = (1, [('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')]),
        [@"\W"] = (-1, [('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')]),
    };

    private static readonly Dictionary<string, (int Sign, (int, int)[] Ranges)> PosixGroups = BuildPosix();

    private static Dictionary<string, (int, (int, int)[])> BuildPosix()
    {
        var plain = new Dictionary<string, (int, int)[]>
        {
            ["alnum"] = [('0', '9'), ('A', 'Z'), ('a', 'z')],
            ["alpha"] = [('A', 'Z'), ('a', 'z')],
            ["ascii"] = [(0, 0x7F)],
            ["blank"] = [('\t', '\t'), (' ', ' ')],
            ["cntrl"] = [(0, 0x1F), (0x7F, 0x7F)],
            ["digit"] = [('0', '9')],
            ["graph"] = [('!', '~')],
            ["lower"] = [('a', 'z')],
            ["print"] = [(' ', '~')],
            ["punct"] = [('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
            ["space"] = [('\t', '\r'), (' ', ' ')],
            ["upper"] = [('A', 'Z')],
            ["word"] = [('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')],
            ["xdigit"] = [('0', '9'), ('A', 'F'), ('a', 'f')],
        };
        var all = new Dictionary<string, (int, (int, int)[])>();
        foreach (var (name, ranges) in plain)
        {
            all[$"[:{name}:]"] = (1, ranges);
            all[$"[:^{name}:]"] = (-1, ranges);
        }
        return all;
    }

    private static void AddGroup(List<(int Lo, int Hi)> into, int sign, IEnumerable<(int Lo, int Hi)> ranges, bool fold)
    {
        var cleaned = Clean(fold ? FoldClass(ranges.ToList()) : ranges.ToList());
        into.AddRange(sign < 0 ? Negate(cleaned) : cleaned);
    }

    // \d \D \s \S \w \W at s[at]; the index after, or -1.
    private static int PerlClass(int[] s, int at, bool fold, List<(int Lo, int Hi)> into)
    {
        if (at + 1 >= s.Length || s[at] != '\\' || s[at + 1] > 'z' || !PerlGroups.TryGetValue(Text(s, at, at + 2), out var group))
        {
            return -1;
        }
        AddGroup(into, group.Sign, group.Ranges, fold);
        return at + 2;
    }

    // [:alpha:] at s[at]; the index after, or -1 when it is not one.
    private static int NamedClass(int[] s, int at, bool fold, List<(int Lo, int Hi)> into)
    {
        var close = -1;
        for (var j = at + 2; j + 1 < s.Length; j++)
        {
            if (s[j] == ':' && s[j + 1] == ']')
            {
                close = j;
                break;
            }
        }
        if (close < 0)
        {
            return -1;
        }
        var name = Text(s, at, close + 2);
        if (!PosixGroups.TryGetValue(name, out var group))
        {
            throw Bad("invalid character class range", name);
        }
        AddGroup(into, group.Sign, group.Ranges, fold);
        return close + 2;
    }

    // \pL \p{Greek} \P{^L} at s[at]; the index after, or -1 when s[at..] is no \p or \P.
    private static int UnicodeClass(int[] s, int at, bool fold, List<(int Lo, int Hi)> into)
    {
        if (at + 1 >= s.Length || s[at] != '\\' || (s[at + 1] != 'p' && s[at + 1] != 'P'))
        {
            return -1;
        }
        var sign = s[at + 1] == 'P' ? -1 : 1;
        var i = at + 2;
        string name, seq;
        if (i >= s.Length || s[i] != '{')
        {
            var single = i < s.Length ? char.ConvertFromUtf32(s[i]) : "";
            i = Math.Min(s.Length, i + 1);
            seq = Text(s, at, i);
            name = single;
        }
        else
        {
            var end = Array.IndexOf(s, '}', at);
            if (end < 0)
            {
                throw Bad("invalid character class range", Text(s, at, s.Length));
            }
            seq = Text(s, at, end + 1);
            name = Text(s, at + 3, end);
            i = end + 1;
        }
        if (name.StartsWith('^'))
        {
            sign = -sign;
            name = name[1..];
        }
        var (table, tableSign) = UnicodeTable(name) ?? throw Bad("invalid character class range", seq);
        AddGroup(into, sign * tableSign, table, fold);
        return i;
    }

    // Go canonicalName: a capital first letter, then lower case, without underscores, spaces and hyphens.
    private static string CanonicalName(string name)
    {
        var sb = new StringBuilder();
        foreach (var c in name)
        {
            if (c is '_' or '-' or ' ')
            {
                continue;
            }
            sb.Append(sb.Length == 0 ? (c is >= 'a' and <= 'z' ? (char)(c - 32) : c) : (c is >= 'A' and <= 'Z' ? (char)(c + 32) : c));
        }
        return sb.ToString();
    }

    private static readonly Dictionary<string, string> CategoryAliases = new(StringComparer.Ordinal)
    {
        ["Casedletter"] = "LC", ["Closepunctuation"] = "Pe", ["Combiningmark"] = "M", ["Connectorpunctuation"] = "Pc",
        ["Control"] = "Cc", ["Currencysymbol"] = "Sc", ["Dashpunctuation"] = "Pd", ["Decimalnumber"] = "Nd",
        ["Enclosingmark"] = "Me", ["Finalpunctuation"] = "Pf", ["Format"] = "Cf", ["Initialpunctuation"] = "Pi",
        ["Letter"] = "L", ["Letternumber"] = "Nl", ["Lineseparator"] = "Zl", ["Lowercaseletter"] = "Ll", ["Mark"] = "M",
        ["Mathsymbol"] = "Sm", ["Modifierletter"] = "Lm", ["Modifiersymbol"] = "Sk", ["Nonspacingmark"] = "Mn",
        ["Number"] = "N", ["Openpunctuation"] = "Ps", ["Other"] = "C", ["Otherletter"] = "Lo", ["Othernumber"] = "No",
        ["Otherpunctuation"] = "Po", ["Othersymbol"] = "So", ["Paragraphseparator"] = "Zp", ["Privateuse"] = "Co",
        ["Punctuation"] = "P", ["Separator"] = "Z", ["Spaceseparator"] = "Zs", ["Spacingmark"] = "Mc", ["Surrogate"] = "Cs",
        ["Symbol"] = "S", ["Titlecaseletter"] = "Lt", ["Unassigned"] = "Cn", ["Uppercaseletter"] = "Lu",
        ["Cntrl"] = "Cc", ["Digit"] = "Nd", ["Punct"] = "P",
    };

    // Go unicodeTable: the ranges of a category or script, and whether they are to be inverted.
    private static ((int Lo, int Hi)[] Ranges, int Sign)? UnicodeTable(string written)
    {
        var name = CanonicalName(written);
        switch (name)
        {
            case "Any": return ([(0, MaxRune)], 1);
            case "Assigned": return (Categories.Value["Cn"], -1);
            case "Ascii": return ([(0, 0x7F)], 1);
            case "Lc": return (Categories.Value["LC"], 1);
        }
        if (Categories.Value.TryGetValue(name, out var category))
        {
            return (category, 1);
        }
        if (Scripts.Value.TryGetValue(name, out var script))
        {
            return (script, 1);
        }
        return CategoryAliases.TryGetValue(name, out var actual) ? (Categories.Value[actual], 1) : null;
    }

    private static readonly Lazy<Dictionary<string, (int, int)[]>> Categories = new(() =>
    {
        var two = new Dictionary<UnicodeCategory, string>
        {
            [UnicodeCategory.UppercaseLetter] = "Lu", [UnicodeCategory.LowercaseLetter] = "Ll", [UnicodeCategory.TitlecaseLetter] = "Lt",
            [UnicodeCategory.ModifierLetter] = "Lm", [UnicodeCategory.OtherLetter] = "Lo", [UnicodeCategory.NonSpacingMark] = "Mn",
            [UnicodeCategory.SpacingCombiningMark] = "Mc", [UnicodeCategory.EnclosingMark] = "Me",
            [UnicodeCategory.DecimalDigitNumber] = "Nd", [UnicodeCategory.LetterNumber] = "Nl", [UnicodeCategory.OtherNumber] = "No",
            [UnicodeCategory.ConnectorPunctuation] = "Pc", [UnicodeCategory.DashPunctuation] = "Pd",
            [UnicodeCategory.OpenPunctuation] = "Ps", [UnicodeCategory.ClosePunctuation] = "Pe",
            [UnicodeCategory.InitialQuotePunctuation] = "Pi", [UnicodeCategory.FinalQuotePunctuation] = "Pf",
            [UnicodeCategory.OtherPunctuation] = "Po", [UnicodeCategory.MathSymbol] = "Sm", [UnicodeCategory.CurrencySymbol] = "Sc",
            [UnicodeCategory.ModifierSymbol] = "Sk", [UnicodeCategory.OtherSymbol] = "So", [UnicodeCategory.SpaceSeparator] = "Zs",
            [UnicodeCategory.LineSeparator] = "Zl", [UnicodeCategory.ParagraphSeparator] = "Zp", [UnicodeCategory.Control] = "Cc",
            [UnicodeCategory.Format] = "Cf", [UnicodeCategory.Surrogate] = "Cs", [UnicodeCategory.PrivateUse] = "Co",
            [UnicodeCategory.OtherNotAssigned] = "Cn",
        };
        var lists = new Dictionary<string, List<(int Lo, int Hi)>>();
        void Put(string key, int r)
        {
            if (!lists.TryGetValue(key, out var list))
            {
                lists[key] = list = [];
            }
            if (list.Count > 0 && list[^1].Hi == r - 1)
            {
                list[^1] = (list[^1].Lo, r);
            }
            else
            {
                list.Add((r, r));
            }
        }
        for (var r = 0; r <= MaxRune; r++)
        {
            var code = two[CharUnicodeInfo.GetUnicodeCategory(r)];
            Put(code, r);
            Put(code[..1], r);
            if (code is "Lu" or "Ll" or "Lt")
            {
                Put("LC", r);
            }
        }
        return lists.ToDictionary(kv => kv.Key, kv => kv.Value.ToArray());
    });

    private static readonly Lazy<Dictionary<string, (int, int)[]>> Scripts = new(() =>
        ScriptData.Split(';', StringSplitOptions.RemoveEmptyEntries).Select(entry => entry.Split('=')).ToDictionary(
            parts => parts[0],
            parts => parts[1].Split(',').Select(range =>
            {
                var ends = range.Split('-');
                var lo = int.Parse(ends[0], NumberStyles.HexNumber);
                return (lo, ends.Length == 1 ? lo : int.Parse(ends[1], NumberStyles.HexNumber));
            }).ToArray()));

    // Sorted, merged ranges.
    private static List<(int Lo, int Hi)> Clean(IEnumerable<(int Lo, int Hi)> ranges)
    {
        var sorted = ranges.OrderBy(r => r.Lo).ThenByDescending(r => r.Hi).ToList();
        var merged = new List<(int Lo, int Hi)>();
        foreach (var (lo, hi) in sorted)
        {
            if (merged.Count > 0 && lo <= merged[^1].Hi + 1)
            {
                merged[^1] = (merged[^1].Lo, Math.Max(merged[^1].Hi, hi));
            }
            else
            {
                merged.Add((lo, hi));
            }
        }
        return merged;
    }

    private static List<(int Lo, int Hi)> Negate(List<(int Lo, int Hi)> cleaned)
    {
        var result = new List<(int, int)>();
        var next = 0;
        foreach (var (lo, hi) in cleaned)
        {
            if (lo > next)
            {
                result.Add((next, lo - 1));
            }
            next = hi + 1;
        }
        if (next <= MaxRune)
        {
            result.Add((next, MaxRune));
        }
        return result;
    }

    // ---------------------------------------------------------------------------------------- case folding

    // Go's simple case folding: the runes that fold to one another (k, K and the Kelvin sign; s, S and the long s).
    private static readonly Lazy<(Dictionary<int, int[]> OrbitOf, List<int[]> Orbits)> Folding = new(() =>
    {
        var byKey = new Dictionary<int, List<int>>();
        for (var r = 0; r <= MaxRune; r++)
        {
            if (r is >= 0xD800 and <= 0xDFFF)
            {
                continue;
            }
            var rune = new Rune(r);
            var upper = Rune.ToUpperInvariant(rune);
            var lower = Rune.ToLowerInvariant(rune);
            if (upper.Value == r && lower.Value == r)
            {
                continue;
            }
            var key = Rune.ToLowerInvariant(upper).Value;
            if (!byKey.TryGetValue(key, out var list))
            {
                byKey[key] = list = [];
            }
            list.Add(r);
        }
        var orbits = new List<int[]>();
        var of = new Dictionary<int, int[]>();
        foreach (var (key, members) in byKey)
        {
            if (!members.Contains(key))
            {
                members.Add(key);
            }
            var orbit = members.Distinct().ToArray();
            if (orbit.Length > 1)
            {
                orbits.Add(orbit);
                foreach (var r in orbit)
                {
                    of[r] = orbit;
                }
            }
        }
        return (of, orbits);
    });

    // The ranges plus every rune that folds to one of their runes.
    private static List<(int Lo, int Hi)> FoldClass(List<(int Lo, int Hi)> ranges)
    {
        var cleaned = Clean(ranges);
        var result = new List<(int, int)>(cleaned);
        foreach (var orbit in Folding.Value.Orbits)
        {
            if (orbit.Any(r => Contains(cleaned, r)))
            {
                result.AddRange(orbit.Select(r => (r, r)));
            }
        }
        return Clean(result);
    }

    private static bool Contains(List<(int Lo, int Hi)> cleaned, int r)
    {
        int lo = 0, hi = cleaned.Count - 1;
        while (lo <= hi)
        {
            var mid = (lo + hi) / 2;
            if (r < cleaned[mid].Lo)
            {
                hi = mid - 1;
            }
            else if (r > cleaned[mid].Hi)
            {
                lo = mid + 1;
            }
            else
            {
                return true;
            }
        }
        return false;
    }

    // ---------------------------------------------------------------------------------------- output

    private static string U(int unit) => "\\u" + unit.ToString("X4", CultureInfo.InvariantCulture);

    private const string Nothing = @"[^\u0000-\uFFFF]";

    // Every boundary of a class range beyond U+FFFF, so that a stretch between two cuts is all in or all out.
    private static void Collect(Node node, SortedSet<int> cuts)
    {
        void Cut(int lo, int hi)
        {
            if (hi >= 0x10000)
            {
                cuts.Add(Math.Max(lo, 0x10000));
                cuts.Add(hi + 1);
            }
        }
        switch (node)
        {
            case Lit lit:
                Cut(lit.Rune, lit.Rune);
                if (lit.Fold && Folding.Value.OrbitOf.TryGetValue(lit.Rune, out var orbit))
                {
                    foreach (var r in orbit)
                    {
                        Cut(r, r);
                    }
                }
                break;
            case Class cls:
                foreach (var (lo, hi) in cls.Ranges)
                {
                    Cut(lo, hi);
                }
                break;
            case Group group:
                Collect(group.Sub, cuts);
                break;
            case Repeat rep:
                Collect(rep.Sub, cuts);
                break;
            case Seq seq:
                foreach (var item in seq.Items)
                {
                    Collect(item, cuts);
                }
                break;
        }
    }

    private static string EmitAll(Node root, int[] cuts, bool exact)
    {
        var sb = new StringBuilder();
        Emit(root, sb, cuts, exact);
        return sb.ToString();
    }

    // \b and \B with ASCII word characters, as Go has them: needs lookarounds, so only the backtracking engine.
    private const string W = @"[0-9A-Za-z_]";
    private const string WordBoundary = "(?:(?<=" + W + ")(?!" + W + ")|(?<!" + W + ")(?=" + W + "))";
    private const string NotWordBoundary = "(?:(?<=" + W + ")(?=" + W + ")|(?<!" + W + ")(?!" + W + "))";

    private static void Emit(Node node, StringBuilder sb, int[] cuts, bool exact)
    {
        switch (node)
        {
            case Lit lit:
                if (lit.Fold && Folding.Value.OrbitOf.TryGetValue(lit.Rune, out var orbit))
                {
                    sb.Append(ClassText(Clean(orbit.Select(r => (r, r)).ToList()), cuts));
                }
                else
                {
                    sb.Append(ClassText([(lit.Rune, lit.Rune)], cuts));
                }
                break;
            case Class cls:
                sb.Append(ClassText(cls.Ranges, cuts));
                break;
            case Raw raw:
                sb.Append(raw.Text);
                break;
            case Boundary boundary:
                sb.Append(exact ? (boundary.Negated ? NotWordBoundary : WordBoundary) : (boundary.Negated ? @"\B" : @"\b"));
                break;
            case Group group:
                sb.Append("(?:");
                Emit(group.Sub, sb, cuts, exact);
                sb.Append(')');
                break;
            case Repeat rep:
                sb.Append("(?:");
                Emit(rep.Sub, sb, cuts, exact);
                sb.Append(')');
                sb.Append(rep is { Counted: false, Min: 0, Max: -1 } ? "*"
                    : rep is { Counted: false, Min: 1, Max: -1 } ? "+"
                    : rep is { Counted: false, Min: 0, Max: 1 } ? "?"
                    : rep.Max < 0 ? $"{{{rep.Min},}}"
                    : rep.Min == rep.Max ? $"{{{rep.Min}}}"
                    : $"{{{rep.Min},{rep.Max}}}");
                break;
            case Seq seq:
                sb.Append("(?:");
                for (var i = 0; i < seq.Items.Count; i++)
                {
                    if (i > 0 && seq.Alternation)
                    {
                        sb.Append('|');
                    }
                    Emit(seq.Items[i], sb, cuts, exact);
                }
                sb.Append(')');
                break;
        }
    }

    // A set of code points as one .NET character class over UTF-16 units: the basic plane as it is, a stretch of the
    // rest as its placeholder (see Subject). Surrogates are left out: a subject has none of its own.
    private static string ClassText(List<(int Lo, int Hi)> ranges, int[] cuts)
    {
        var body = new StringBuilder();
        void Add(int lo, int hi)
        {
            body.Append(U(lo));
            if (hi > lo)
            {
                body.Append('-').Append(U(hi));
            }
        }
        foreach (var (lo, hi) in ranges)
        {
            if (lo <= 0xD7FF)
            {
                Add(lo, Math.Min(hi, 0xD7FF));
            }
            if (hi >= 0xE000 && lo <= 0xFFFF)
            {
                Add(Math.Max(lo, 0xE000), Math.Min(hi, 0xFFFF));
            }
            if (hi >= 0x10000)
            {
                Add(0xD800 + Stretch(cuts, Math.Max(lo, 0x10000)), 0xD800 + Stretch(cuts, hi));
            }
        }
        return body.Length == 0 ? Nothing : $"[{body}]";
    }

    // The pattern as code points; a lone surrogate is U+FFFD, as Go's JSON decoding would have made it.
    private static int[] Runes(string s)
    {
        var runes = new List<int>(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                runes.Add(char.ConvertToUtf32(s[i], s[i + 1]));
                i++;
            }
            else
            {
                runes.Add(char.IsSurrogate(s[i]) ? 0xFFFD : s[i]);
            }
        }
        return runes.ToArray();
    }
}
