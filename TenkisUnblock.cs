// Tenki's Unblock: opens websites that are blocked by DNS or by site name (SNI/Host).
//
// It only touches two kinds of packets:
//  - DNS queries. The program asks an unblocked DNS server itself and hands the answer
//    back to the computer as if it came from the original server. This works for IPv4,
//    IPv6 and link-local (fe80::) DNS servers, and Windows DNS settings stay unchanged.
//  - The first packets of each web connection (server hello-back and the TLS ClientHello
//    or HTTP request). Connections inside the home network are left alone.
// Downloads, uploads and game traffic never pass through the program.
// If a site does not open, the program tries the other methods on it in the background and
// remembers the one that works, for that site only (sites.txt). It picks the method for the
// whole connection the same way and picks again on another network (networks.txt).
//
// Usage (administrator):
//   TenkisUnblock.exe                      run in a window, stop when the window closes
//   TenkisUnblock.exe feedback             ask a few questions, test and prepare a report
//   TenkisUnblock.exe test                 show which methods work on this connection
//   When started as a Windows service it runs without a window.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

public static class WinDivert
{
    const string Dll = "WinDivert.dll";
    const CallingConvention C = CallingConvention.Cdecl;

    [DllImport(Dll, CallingConvention = C, CharSet = CharSet.Ansi, SetLastError = true)]
    static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);
    [DllImport(Dll, CallingConvention = C, SetLastError = true)]
    public static extern bool WinDivertRecv(IntPtr h, byte[] packet, uint len, out uint recvLen, byte[] addr);
    [DllImport(Dll, CallingConvention = C, SetLastError = true)]
    public static extern bool WinDivertSend(IntPtr h, byte[] packet, uint len, out uint sendLen, byte[] addr);
    [DllImport(Dll, CallingConvention = C, SetLastError = true)]
    public static extern bool WinDivertShutdown(IntPtr h, int how);
    [DllImport(Dll, CallingConvention = C, SetLastError = true)]
    public static extern bool WinDivertClose(IntPtr h);
    [DllImport(Dll, CallingConvention = C, SetLastError = true)]
    public static extern bool WinDivertHelperCalcChecksums(byte[] packet, uint len, byte[] addr, ulong flags);
    [DllImport(Dll, CallingConvention = C, CharSet = CharSet.Ansi)]
    public static extern bool WinDivertHelperCompileFilter(string filter, int layer, byte[] obj, uint objLen, out IntPtr err, out uint pos);

    public const ulong Drop = 0x2;
    public const ulong Watch = 0x1 | 0x4;  // SNIFF | RECV_ONLY: copies of packets
    public const ulong SendOnly = 0x8;
    public const int AddressSize = 80;
    public const int MaxPacket = 40 + 0xFFFF;

    public static IntPtr Open(string filter, short priority, ulong flags)
    {
        for (bool retry = true; ; retry = false)
        {
            IntPtr h = WinDivertOpen(filter, 0, priority, flags);
            if (h != new IntPtr(-1)) return h;
            int error = Marshal.GetLastWin32Error();
            // File or folder not found: Windows may still point to a driver in a folder that was
            // moved or deleted, for example an old GoodbyeDPI. Remove that entry and try once more.
            bool missing = error == 2 || error == 3;
            if (missing) RemoveStoppedDriver();
            if (!missing || !retry) throw new Win32Exception(error);
        }
    }

    static void RemoveStoppedDriver()
    {
        using (var driver = ServiceController.GetDevices().FirstOrDefault(d => d.ServiceName == "WinDivert"))
            if (driver == null || driver.Status != ServiceControllerStatus.Stopped) return;
        var info = new ProcessStartInfo("sc.exe", "delete WinDivert") { UseShellExecute = false, CreateNoWindow = true };
        using (Process p = Process.Start(info)) p.WaitForExit(5000);
    }
}

// How to get past a filter that reads the site name. Written as parts joined with "+":
//   ttl=N      decoy that expires after N hops: it reaches the filter but not the website
//   ttl=auto   the same, with N worked out from the distance to the website
//   badseq     decoy with old sequence numbers, which the website ignores
//   badsum     decoy with a wrong checksum, which the website throws away
//   md5sig     decoy with a TCP signature nobody asked for, which most websites throw away
//   split      real request cut after 2 bytes, parts sent in reverse order
//   splitname  real request cut in the middle of the site name, parts sent in reverse order
//   overlap    decoy in front of the real request, in the same packet; the website cuts it off
//   tlsrec     real request written as two TLS records, cut in the middle of the site name
//   oob        extra "urgent" byte in the middle of the site name, which the website skips
//   noquic     block QUIC, so browsers use normal connections the program can handle
public sealed class BypassMethod
{
    public readonly int Ttl;
    public readonly bool AutoTtl, BadSeq, BadSum, Md5Sig, Split, SplitName, Overlap, TlsRec, Oob, NoQuic;
    readonly string text;

    BypassMethod(string text)
    {
        this.text = text;
        if (text == "none") return;
        foreach (string part in text.Split('+'))
        {
            Match m = Regex.Match(part, @"^ttl=([1-9]\d?)$");
            if (m.Success) Ttl = int.Parse(m.Groups[1].Value);
            else if (part == "ttl=auto") AutoTtl = true;
            else if (part == "badseq") BadSeq = true;
            else if (part == "badsum") BadSum = true;
            else if (part == "md5sig") Md5Sig = true;
            else if (part == "split") Split = true;
            else if (part == "splitname") SplitName = true;
            else if (part == "overlap") Overlap = true;
            else if (part == "tlsrec") TlsRec = true;
            else if (part == "oob") Oob = true;
            else if (part == "noquic") NoQuic = true;
            else throw new FormatException("Unknown method: " + text);
        }
        if ((Overlap ? 1 : 0) + (TlsRec ? 1 : 0) + (Oob ? 1 : 0) > 1) throw new FormatException("These methods do not go together: " + text);
    }

    public bool None { get { return text == "none"; } }

    // How many bytes longer the request becomes.
    public int Extra { get { return TlsRec ? 5 : Oob ? 1 : 0; } }

    public static BypassMethod Parse(string s) { return new BypassMethod(s.Trim()); }
    public override string ToString() { return text; }

    // Time to live for the decoy, or 0 to send none. serverTtl is the TTL seen on a packet
    // from the server (0 = not seen). The automatic value is the same as GoodbyeDPI's.
    public int DecoyTtl(int serverTtl)
    {
        // Systems start at 64 or 128, so the difference is the distance.
        int hops = serverTtl > 98 && serverTtl < 128 ? 128 - serverTtl
                 : serverTtl > 34 && serverTtl < 64 ? 64 - serverTtl : 0;
        if (!AutoTtl) return hops > 0 && hops <= Ttl ? 0 : Ttl;
        if (hops < 3) return 0;
        int ttl = hops - 4;
        if (ttl < 4 && hops <= 9) ttl = hops - 1 - (int)(3 * (hops / 10f));
        return Math.Min(ttl, 10);
    }
}

public static class Packet
{
    static readonly byte[] FakeTls = TlsClientHello("www.w3.org");
    static readonly byte[] FakeHttp = Encoding.ASCII.GetBytes(
        "GET / HTTP/1.1\r\nHost: www.w3.org\r\nUser-Agent: curl/8.4.0\r\nAccept: */*\r\n\r\n");

    // Turns one captured request packet into the finished packets to send.
    // longer: the connection has room for the extra bytes of tlsrec or oob (see SiteEngine).
    public static List<byte[]> Transform(byte[] raw, int length, BypassMethod method, int decoyTtl, bool longer = false)
    {
        byte[] p = Slice(raw, 0, length);
        var output = new List<byte[]>();
        bool v4 = (p[0] >> 4) == 4;
        int ip = v4 ? (p[0] & 15) * 4 : 40;
        // With IPv6 extension headers the TCP header is not at a fixed place; leave it alone.
        if (!v4 && p[6] != 6) { output.Add(p); return output; }

        int headers = ip + (p[ip + 12] >> 4) * 4;
        int middle = 0;  // where the extra bytes were added
        if (longer)
        {
            // Browsers write the parts of a request in random order, so the name can be in the next
            // packet. Then cut right after the start: the record headers need the first 5 bytes.
            middle = Math.Min(length - headers, Math.Max(6, NameMiddle(p, headers, length) - headers));
            p = Build(p, ip, headers, Longer(Slice(p, headers, length - headers), middle, method.TlsRec), -method.Extra);
            length = p.Length;
            middle += method.TlsRec ? 5 : 1;
        }
        int payload = length - headers;
        byte[] decoy = ((p[ip + 2] << 8) | p[ip + 3]) == 443 ? FakeTls : FakeHttp;

        if (decoyTtl > 0)
        {
            byte[] fake = Build(p, ip, headers, decoy, 0);
            fake[v4 ? 8 : 7] = (byte)decoyTtl;
            output.Add(fake);
        }
        byte[] damaged = null;
        if (method.BadSum) output.Add(damaged = Build(p, ip, headers, decoy, 0));
        if (method.BadSeq)
        {
            byte[] fake = Build(p, ip, headers, decoy, -10000);
            Write32(fake, ip + 8, Read32(fake, ip + 8) - 66000);  // acknowledgement number
            output.Add(fake);
        }
        if (method.Md5Sig && headers - ip <= 40)
        {
            // Option 19 with 16 random bytes, between two 1-byte fillers.
            byte[] signed = new byte[headers + 20], signature = Guid.NewGuid().ToByteArray();
            Buffer.BlockCopy(p, 0, signed, 0, headers);
            signed[headers] = signed[headers + 1] = 1;
            signed[headers + 2] = 19;
            signed[headers + 3] = 18;
            signature.CopyTo(signed, headers + 4);
            signed[ip + 12] += 5 << 4;
            output.Add(Build(signed, ip, headers + 20, decoy, 0));
        }

        int cut = longer ? middle : method.SplitName ? NameMiddle(p, headers, length) - headers : method.Split ? 2 : 0;
        if (longer)
        {
            byte[] first = Build(p, ip, headers, Slice(p, headers, cut), 0), second = Build(p, ip, headers, Slice(p, headers + cut, payload - cut), cut);
            if (method.Split || method.SplitName) { output.Add(second); output.Add(first); }
            else if (length > MaxLonger) { output.Add(first); output.Add(second); }
            else output.Add(first = p);
            if (method.Oob) { first[ip + 13] |= 0x20; Write16(first, ip + 18, middle); }  // urgent byte: the last one before "middle"
        }
        else if (method.Overlap && payload > 1)
        {
            byte[] first = new byte[decoy.Length + 1];
            decoy.CopyTo(first, 0);
            first[decoy.Length] = p[headers];
            output.Add(Build(p, ip, headers, first, -decoy.Length));
            output.Add(Build(p, ip, headers, Slice(p, headers + 1, payload - 1), 1));
        }
        else if (cut > 0 && payload > cut)
        {
            output.Add(Build(p, ip, headers, Slice(p, headers + cut, payload - cut), cut));
            output.Add(Build(p, ip, headers, Slice(p, headers, cut), 0));
        }
        else output.Add(p);

        foreach (byte[] x in output) WinDivert.WinDivertHelperCalcChecksums(x, (uint)x.Length, null, 0);
        if (damaged != null) damaged[ip + 17] ^= 1;
        return output;
    }

    // Packets of this size fit through every normal connection. Longer requests go in two packets.
    const int MaxLonger = 1280;

    static byte[] Longer(byte[] request, int middle, bool tlsRecord)
    {
        byte[] before = Slice(request, 0, middle), after = Slice(request, middle, request.Length - middle);
        if (!tlsRecord) return Join(before, new byte[] { (byte)'a' }, after);
        int size = (request[3] << 8) | request[4];  // can go on in the next packet
        Write16(before, 3, middle - 5);
        return Join(before, new byte[] { request[0], request[1], request[2] }, B16(size - (middle - 5)), after);
    }

    // Changes one of the two counters of a TCP packet: sent (at 4) or received (at 8) bytes.
    public static void MoveCounter(byte[] p, int length, int tcp, int at, int by)
    {
        Write32(p, tcp + at, unchecked(Read32(p, tcp + at) + (uint)by));
        WinDivert.WinDivertHelperCalcChecksums(p, (uint)length, null, 0);
    }

    // The packet that confirms a server's SYN-ACK. flow: the first 4 bytes of the connection's SYN.
    // In IPv6 they have a number that must stay the same, because big sites use it to send all
    // packets of a connection to the same server.
    public static byte[] Confirm(byte[] p, uint flow)
    {
        bool v4 = (p[0] >> 4) == 4;
        int tcp = v4 ? (p[0] & 15) * 4 : 40;
        byte[] r = Reply(p, tcp, Read32(p, tcp + 8), unchecked(Read32(p, tcp + 4) + 1), 0x10);  // ACK
        if (!v4) Write32(r, 0, flow);
        return r;
    }

    // What the server would send to refuse the request p.
    public static byte[] Reset(byte[] p)
    {
        int tcp = (p[0] >> 4) == 4 ? (p[0] & 15) * 4 : 40;
        return Reply(p, tcp, Read32(p, tcp + 8), 0, 4);  // RST
    }

    // An empty TCP packet in the opposite direction of p.
    static byte[] Reply(byte[] p, int tcp, uint seq, uint ack, byte flags)
    {
        bool v4 = (p[0] >> 4) == 4;
        int newTcp = v4 ? 20 : 40, addrAt = v4 ? 12 : 8, addrLen = v4 ? 4 : 16;
        byte[] r = new byte[newTcp + 20];
        if (v4) { r[0] = 0x45; Write16(r, 2, r.Length); r[6] = 0x40; r[8] = 128; r[9] = 6; }
        else { r[0] = 0x60; Write16(r, 4, 20); r[6] = 6; r[7] = 128; }
        Buffer.BlockCopy(p, addrAt + addrLen, r, addrAt, addrLen);
        Buffer.BlockCopy(p, addrAt, r, addrAt + addrLen, addrLen);
        Buffer.BlockCopy(p, tcp + 2, r, newTcp, 2);
        Buffer.BlockCopy(p, tcp, r, newTcp + 2, 2);
        Write32(r, newTcp + 4, seq);
        Write32(r, newTcp + 8, ack);
        r[newTcp + 12] = 5 << 4;
        r[newTcp + 13] = flags;
        Write16(r, newTcp + 14, 1024);
        WinDivert.WinDivertHelperCalcChecksums(r, (uint)r.Length, null, 0);
        return r;
    }

    public static byte[] Copy(byte[] p, int length) { return Slice(p, 0, length); }

    // The website's address: the destination of an outgoing packet, the source of an incoming one.
    public static IPAddress Remote(byte[] p, bool outbound)
    {
        bool v4 = (p[0] >> 4) == 4;
        int size = v4 ? 4 : 16;
        return new IPAddress(Slice(p, (v4 ? 12 : 8) + (outbound ? size : 0), size));
    }

    public static int Ttl(byte[] p) { return p[(p[0] >> 4) == 4 ? 8 : 7]; }

    // Home network addresses, such as the router's own page.
    public static bool IsLocal(IPAddress a)
    {
        byte[] b = a.GetAddressBytes();
        if (b.Length == 16) return (b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80);
        return b[0] == 10 || b[0] == 127 || (b[0] == 172 && (b[1] & 0xF0) == 16)
            || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
    }

    // The DNS query inside a UDP packet, or null if it is not understood.
    public static byte[] DnsPayload(byte[] p, int length)
    {
        bool v4 = (p[0] >> 4) == 4;
        int ip = v4 ? (p[0] & 15) * 4 : 40;
        if (p[v4 ? 9 : 6] != 17 || length < ip + 8 + 12) return null;
        return Slice(p, ip + 8, length - ip - 8);
    }

    // Builds a reply that looks like it came from the server the query was sent to.
    public static byte[] DnsReply(byte[] p, byte[] answer)
    {
        bool v4 = (p[0] >> 4) == 4;
        int ip = v4 ? (p[0] & 15) * 4 : 40, newIp = v4 ? 20 : 40;
        int addrAt = v4 ? 12 : 8, addrLen = v4 ? 4 : 16, udp = 8 + answer.Length;
        byte[] r = new byte[newIp + udp];
        if (v4) { r[0] = 0x45; Write16(r, 2, r.Length); r[8] = 64; r[9] = 17; }
        else { r[0] = 0x60; Write16(r, 4, udp); r[6] = 17; r[7] = 64; }
        Buffer.BlockCopy(p, addrAt + addrLen, r, addrAt, addrLen);
        Buffer.BlockCopy(p, addrAt, r, addrAt + addrLen, addrLen);
        r[newIp] = p[ip + 2]; r[newIp + 1] = p[ip + 3];
        r[newIp + 2] = p[ip]; r[newIp + 3] = p[ip + 1];
        Write16(r, newIp + 4, udp);
        Buffer.BlockCopy(answer, 0, r, newIp + 8, answer.Length);
        return r;
    }

    // Copies the headers of p, replaces the payload and moves the TCP sequence number.
    static byte[] Build(byte[] p, int ip, int headers, byte[] payload, int offset)
    {
        byte[] r = new byte[headers + payload.Length];
        Buffer.BlockCopy(p, 0, r, 0, headers);
        Buffer.BlockCopy(payload, 0, r, headers, payload.Length);
        if ((p[0] >> 4) == 4) Write16(r, 2, r.Length);
        else Write16(r, 4, r.Length - 40);
        Write32(r, ip + 4, unchecked(Read32(r, ip + 4) + (uint)offset));
        return r;
    }

    static byte[] Slice(byte[] p, int start, int length)
    {
        byte[] r = new byte[length];
        Buffer.BlockCopy(p, start, r, 0, length);
        return r;
    }

    // The site name in a TLS ClientHello that starts at p[start], or null if it is not there.
    public static string SiteName(byte[] p, int start, int length)
    {
        int size, at = FindSiteName(p, start, length, out size);
        return at < 0 ? null : Encoding.ASCII.GetString(p, at, size);
    }

    // Where to cut a request so that the site name is in two parts; after 2 bytes if it has no name.
    static int NameMiddle(byte[] p, int start, int length)
    {
        int size, at = -1;
        if (p[start] == 0x16) at = FindSiteName(p, start, length, out size);
        else
        {
            Match m = Regex.Match(Encoding.ASCII.GetString(p, start, length - start), "\r\nHost: *([^\r\n]+)", RegexOptions.IgnoreCase);
            size = m.Groups[1].Length;
            if (m.Success) at = start + m.Groups[1].Index;
        }
        return at < 0 || size < 2 ? start + 2 : at + size / 2;
    }

    static int FindSiteName(byte[] p, int start, int length, out int nameLength)
    {
        nameLength = 0;
        int i = start + 43;                                                // record and handshake headers, version, random
        if (i >= length) return -1;
        i += 1 + p[i];                                                     // session id
        if (i + 2 > length) return -1;
        i += 2 + ((p[i] << 8) | p[i + 1]);                                 // cipher suites
        if (i >= length) return -1;
        i += 1 + p[i] + 2;                                                 // compression methods, extensions length
        while (i + 4 <= length)
        {
            int type = (p[i] << 8) | p[i + 1], size = (p[i + 2] << 8) | p[i + 3];
            i += 4;
            if (type == 0)
            {
                if (i + 5 > length) return -1;
                int n = (p[i + 3] << 8) | p[i + 4];
                if (i + 5 + n > length) return -1;
                nameLength = n;
                return i + 5;
            }
            i += size;
        }
        return -1;
    }

    // The site a request is for: the name inside it, or else the name its address was looked up for.
    public static string Site(byte[] p, int length, IPAddress server, Func<IPAddress, string> nameOf)
    {
        int tcp = (p[0] >> 4) == 4 ? (p[0] & 15) * 4 : 40, payload = tcp + (p[tcp + 12] >> 4) * 4;
        string name = payload < length && p[payload] == 0x16 ? SiteName(p, payload, length) : null;
        // With encrypted ClientHello the packet has only this shared name.
        return name == null || name == "cloudflare-ech.com" ? nameOf(server) : name.ToLowerInvariant();
    }

    static void Write16(byte[] b, int i, int v) { b[i] = (byte)(v >> 8); b[i + 1] = (byte)v; }
    static void Write32(byte[] b, int i, uint v) { Write16(b, i, (int)(v >> 16)); Write16(b, i + 2, (int)(v & 0xFFFF)); }
    public static uint Read32(byte[] b, int i) { return (uint)b[i] << 24 | (uint)b[i + 1] << 16 | (uint)b[i + 2] << 8 | b[i + 3]; }

    public static byte[] TlsClientHello(string host)
    {
        var random = new Random();
        byte[] clientRandom = new byte[32], session = new byte[32];
        random.NextBytes(clientRandom);
        random.NextBytes(session);
        byte[] name = Encoding.ASCII.GetBytes(host);

        byte[] extensions = Join(
            Extension(0, Join(B16(name.Length + 3), new byte[] { 0 }, B16(name.Length), name)),
            Extension(11, new byte[] { 1, 0 }),
            Extension(10, new byte[] { 0, 6, 0, 0x1d, 0, 0x17, 0, 0x18 }),
            Extension(16, new byte[] { 0, 12, 2, (byte)'h', (byte)'2', 8, (byte)'h', (byte)'t', (byte)'t', (byte)'p', (byte)'/', (byte)'1', (byte)'.', (byte)'1' }),
            Extension(13, new byte[] { 0, 8, 4, 3, 8, 4, 4, 1, 5, 3 }),
            Extension(43, new byte[] { 2, 3, 3 }));
        byte[] body = Join(new byte[] { 3, 3 }, clientRandom, new byte[] { 32 }, session,
            new byte[] { 0, 8, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 1, 0 });
        // Pad to 517 bytes in total, like browsers do.
        int padding = 517 - 9 - body.Length - 2 - extensions.Length - 4;
        extensions = Join(extensions, Extension(21, new byte[padding]));
        body = Join(body, B16(extensions.Length), extensions);
        return Join(new byte[] { 0x16, 3, 1 }, B16(body.Length + 4), new byte[] { 1, 0 }, B16(body.Length), body);
    }

    static byte[] Extension(int type, byte[] data) { return Join(B16(type), B16(data.Length), data); }
    static byte[] B16(int v) { return new[] { (byte)(v >> 8), (byte)v }; }
    static byte[] Join(params byte[][] parts) { return parts.SelectMany(x => x).ToArray(); }
}

// Reads the packets matching a filter on a background thread.
public abstract class Engine
{
    public Action<Exception> Failed;
    protected IntPtr Handle;
    Thread thread;
    volatile bool stopping;
    protected bool Stopping { get { return stopping; } }

    protected void Start(string filter, short priority, ulong flags = 0)
    {
        Handle = WinDivert.Open(filter, priority, flags);
        thread = new Thread(Loop);
        thread.IsBackground = true;
        thread.Start();
    }

    public virtual void Stop()
    {
        stopping = true;
        WinDivert.WinDivertShutdown(Handle, 3);
        thread.Join(3000);
        WinDivert.WinDivertClose(Handle);
    }

    // The buffers are reused for the next packet.
    protected abstract void OnPacket(byte[] packet, int length, byte[] address);

    void Loop()
    {
        byte[] packet = new byte[WinDivert.MaxPacket], address = new byte[WinDivert.AddressSize];
        uint length;
        while (!stopping)
        {
            if (WinDivert.WinDivertRecv(Handle, packet, (uint)packet.Length, out length, address))
            {
                OnPacket(packet, (int)length, address);
                continue;
            }
            int error = Marshal.GetLastWin32Error();
            if (stopping || error == 232) return;  // ERROR_NO_DATA: handle was shut down
            if (error == 122) continue;            // ERROR_INSUFFICIENT_BUFFER
            if (Failed != null) Failed(new Win32Exception(error));
            return;
        }
    }
}

// Gets past filters that read the site name from the first request packet.
public sealed class SiteEngine : Engine
{
    // The request (TLS ClientHello or HTTP GET/POST/HEAD), and before it the server's
    // SYN-ACK, which shows how far away the server is.
    public const string Filter = "!loopback and !impostor and (" +
        "(outbound and tcp.PayloadLength > 5 and (" +
        "(tcp.DstPort == 443 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1) or " +
        "(tcp.DstPort == 80 and (tcp.Payload32[0] == 0x47455420 or tcp.Payload32[0] == 0x504F5354 or tcp.Payload32[0] == 0x48454144)))) or " +
        "(inbound and tcp.Syn and tcp.Ack and (tcp.SrcPort == 443 or tcp.SrcPort == 80)))";
    // Only while tlsrec or oob is in use: the first packet of a connection, and a refusal of it.
    public const string SynFilter = "!loopback and !impostor and (" +
        "(outbound and tcp.Syn and !tcp.Ack and tcp.PayloadLength == 0 and tcp.DstPort == 443) or " +
        "(inbound and tcp.Rst and tcp.Ack and tcp.SrcPort == 443))";
    // First packet of a QUIC connection, version 1.
    public const string QuicFilter = "outbound and !loopback and !impostor and udp.DstPort == 443 and udp.PayloadLength >= 1200 " +
        "and udp.Payload[0] >= 0xC0 and udp.Payload32[1b] == 1";
    const short Priority = -1000;

    sealed class SynEngine : Engine
    {
        readonly SiteEngine owner;
        public SynEngine(SiteEngine owner) { this.owner = owner; Failed = owner.Failed; Start(SynFilter, Priority); }
        protected override void OnPacket(byte[] packet, int length, byte[] address) { owner.OnPacket(packet, length, address); }
    }

    // tlsrec and oob make the request longer, so every later packet of the connection would have to
    // be renumbered, downloads too. To avoid that, the connection starts counting a few bytes
    // earlier: only its first packets are changed and the rest fits as it is.
    sealed class Started { public uint Seq, Flow; public BypassMethod Method; }
    readonly Dictionary<string, Started> started = new Dictionary<string, Started>();
    // Servers of sites that need tlsrec or oob: known before the site name is.
    readonly Dictionary<IPAddress, BypassMethod> early = new Dictionary<IPAddress, BypassMethod>();
    readonly Dictionary<IPAddress, int> serverTtl = new Dictionary<IPAddress, int>();
    // The program's own test connections, with the method each of them tests.
    readonly ConcurrentDictionary<string, BypassMethod> tests = new ConcurrentDictionary<string, BypassMethod>();
    readonly object handles = new object();

    public int Handled;
    public Func<IPAddress, string> NameOf = _ => null;
    public SiteMethods Sites;  // sites with their own method; null = none
    volatile BypassMethod method;
    IntPtr quic;
    SynEngine syn;
    int testing;

    public SiteEngine(BypassMethod method) { this.method = method; }

    public BypassMethod Method { get { return method; } }

    public BypassMethod MethodFor(string site)
    {
        return (site == null || Sites == null ? null : Sites.For(site)) ?? method;
    }

    public void Start() { Start(Filter, Priority); Update(); }

    public void Use(BypassMethod m) { method = m; Update(); }

    // While testing, the program's own connections may use any method.
    public void Testing(bool on)
    {
        lock (handles) testing += on ? 1 : -1;
        Update();
    }

    // Opens what the methods in use need and closes the rest.
    public void Update()
    {
        lock (handles)
        {
            if (Stopping) return;
            bool needQuic = method.NoQuic, needSyn = testing > 0 || method.Extra > 0 || (Sites != null && Sites.NeedSyn);
            if (needQuic && quic == IntPtr.Zero) quic = WinDivert.Open(QuicFilter, Priority, WinDivert.Drop);
            if (!needQuic) CloseQuic();
            if (needSyn && syn == null) syn = new SynEngine(this);
            if (!needSyn && syn != null) { syn.Stop(); syn = null; }
        }
    }

    void CloseQuic()
    {
        if (quic != IntPtr.Zero) WinDivert.WinDivertClose(quic);
        quic = IntPtr.Zero;
    }

    public override void Stop()
    {
        lock (handles)
        {
            base.Stop();
            CloseQuic();
            if (syn != null) syn.Stop();
            syn = null;
        }
    }

    // Marks a connection the program is about to make as a test of this method.
    public string AddTest(Socket socket, IPAddress server, BypassMethod m)
    {
        socket.Bind(new IPEndPoint(server.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0));
        string key = Key(server, ((IPEndPoint)socket.LocalEndPoint).Port);
        tests[key] = m;
        return key;
    }

    // Later, because its last packets may still be on their way.
    public void RemoveTest(string key)
    {
        BypassMethod m;
        Task.Delay(5000).ContinueWith(_ => tests.TryRemove(key, out m));
    }

    public bool IsTest(string key) { return tests.ContainsKey(key); }

    public static string Key(IPAddress server, int localPort) { return server + " " + localPort; }

    // The next connection to this server must be ready for the method.
    public void Prepare(IPAddress server, BypassMethod m)
    {
        lock (started)
        {
            if (early.Count > 5000) early.Clear();
            if (m.Extra > 0) early[server] = m; else early.Remove(server);
        }
    }

    protected override void OnPacket(byte[] packet, int length, byte[] address)
    {
        bool outbound = (address[10] & 2) != 0, v4 = (packet[0] >> 4) == 4;
        // With IPv6 extension headers the TCP header is not at a fixed place; leave those alone.
        if (!v4 && packet[6] != 6) { Send(packet, length, address); return; }
        IPAddress server = Packet.Remote(packet, outbound);
        int tcp = v4 ? (packet[0] & 15) * 4 : 40, own = tcp + (outbound ? 0 : 2);
        bool isSyn = (packet[tcp + 13] & 2) != 0;
        string key = Key(server, (packet[own] << 8) | packet[own + 1]);
        uint seq = Packet.Read32(packet, tcp + 4);

        if (!outbound)
        {
            Started s;
            lock (started)
            {
                if (isSyn)
                {
                    if (serverTtl.Count > 5000) serverTtl.Clear();
                    serverTtl[server] = Packet.Ttl(packet);
                }
                started.TryGetValue(key, out s);
            }
            if (s != null && Packet.Read32(packet, tcp + 8) == unchecked(s.Seq + 1 - (uint)s.Method.Extra))
            {
                // Windows confirms with the later number, which some servers do not accept.
                if (isSyn) Send(Packet.Confirm(packet, s.Flow), address, true);
                Packet.MoveCounter(packet, length, tcp, 8, s.Method.Extra);
            }
            Send(packet, length, address);
            return;
        }
        if (Packet.IsLocal(server)) { Send(packet, length, address); return; }

        BypassMethod m;
        bool test = tests.TryGetValue(key, out m);
        if (isSyn)
        {
            if (!test) m = MethodFor(NameOf(server));
            lock (started)
            {
                if (!test && m.Extra == 0 && early.ContainsKey(server)) m = early[server];
                if (started.Count > 5000) started.Clear();
                if (m.Extra == 0) started.Remove(key); else started[key] = new Started { Seq = seq, Flow = Packet.Read32(packet, 0), Method = m };
            }
            if (m.Extra > 0) Packet.MoveCounter(packet, length, tcp, 4, -m.Extra);
            Send(packet, length, address);
            return;
        }

        if (!test) m = MethodFor(Packet.Site(packet, length, server, NameOf));
        int ttl;
        bool longer;
        lock (started)
        {
            // The first request of a connection that started earlier must get its extra bytes.
            Started s;
            longer = started.TryGetValue(key, out s) && seq == unchecked(s.Seq + 1);
            if (longer) m = s.Method;
            serverTtl.TryGetValue(server, out ttl);
        }
        if (!longer && m.Extra > 0) Prepare(server, m);
        if (m.None) { Send(packet, length, address); return; }
        if (!test) Interlocked.Increment(ref Handled);
        List<byte[]> parts;
        try { parts = Packet.Transform(packet, length, m, m.DecoyTtl(ttl), longer); }
        catch (Exception e)
        {
            // An odd packet must not stop the program: send it as it is.
            if (!(e is IndexOutOfRangeException) && !(e is ArgumentException)) throw;
            Send(packet, length, address);
            return;
        }
        foreach (byte[] p in parts) Send(p, address, false);
    }

    // Tells the browser that a connection is closed, so it tries again instead of waiting.
    public void Close(byte[] request, byte[] address)
    {
        byte[] a = (byte[])address.Clone();
        a[10] = (byte)((a[10] & 0xFD) | 0x60);  // coming in
        Send(Packet.Reset(request), a, false);
    }

    void Send(byte[] packet, int length, byte[] address)
    {
        uint sent;
        WinDivert.WinDivertSend(Handle, packet, (uint)length, out sent, address);
    }

    // A packet made here: its checksums are already filled in.
    void Send(byte[] packet, byte[] address, bool turn)
    {
        byte[] a = (byte[])address.Clone();
        a[10] |= 0x60;
        if (turn) a[10] |= 2;  // outbound
        Send(packet, packet.Length, a);
    }
}

// Asks the unblocked DNS servers. All queries leave from one port: many providers let each customer
// use a limited number of ports (CGNAT), and a new port for every query would use them up. Then
// games, calls and DNS itself would stop working for a while.
public sealed class DnsClient
{
    // AdGuard's non-filtering server points to nearby servers for sites like Roblox; Quad9 is the backup.
    public static readonly IPEndPoint[] Servers = {
        new IPEndPoint(IPAddress.Parse("94.140.14.140"), 5353),
        new IPEndPoint(IPAddress.Parse("9.9.9.9"), 9953) };
    public static readonly string[] ServerNames = { "AdGuard", "Quad9" };
    // Ask the servers in turn, waiting this long (ms) before the next one. Any answer counts, late ones too.
    static readonly int[] Waits = { 150, 350, 500, 600 };

    sealed class Waiting { public byte[] Query; public volatile byte[] Answer; public readonly ManualResetEventSlim Signal = new ManualResetEventSlim(); }
    readonly ConcurrentDictionary<int, Waiting> waiting = new ConcurrentDictionary<int, Waiting>();
    readonly RandomNumberGenerator random = RandomNumberGenerator.Create();
    readonly UdpClient socket = new UdpClient(new IPEndPoint(IPAddress.Any, 0));
    volatile bool closed;
    // Some networks block those servers too. Then ask over HTTPS until they answer again.
    public static readonly string[] WebServers = { "https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query" };
    public static int CheckMs = 60000;
    volatile bool useWeb;

    public DnsClient()
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        // Without this (SIO_UDP_CONNRESET), one unreachable server makes Receive fail for both.
        socket.Client.ReceiveBufferSize = 1 << 20;
        socket.Client.IOControl(unchecked((int)0x9800000C), new byte[4], null);
        var thread = new Thread(Receive);
        thread.IsBackground = true;
        thread.Start();
    }

    public void Close() { closed = true; socket.Close(); }

    public bool UsesWeb { get { return useWeb; } }

    // The answer, or null if nobody answers.
    public byte[] Ask(byte[] query)
    {
        byte[] answer = useWeb ? null : AskServers(query);
        if (answer != null || closed) return answer;
        answer = AskWeb(query);
        if (answer != null && !useWeb)
        {
            useWeb = true;
            Task.Delay(CheckMs).ContinueWith(_ => CheckServers(query));
        }
        return answer;
    }

    void CheckServers(byte[] query)
    {
        if (closed) return;
        if (AskServers(query) != null) useWeb = false;
        else Task.Delay(CheckMs).ContinueWith(_ => CheckServers(query));
    }

    public static byte[] AskWeb(byte[] query)
    {
        foreach (string server in WebServers)
        {
            try
            {
                var request = (HttpWebRequest)WebRequest.Create(server);
                request.Method = "POST";
                request.ContentType = request.Accept = "application/dns-message";
                request.Timeout = request.ReadWriteTimeout = 2000;
                request.Proxy = null;
                request.ServicePoint.ConnectionLimit = 20;
                request.ServicePoint.Expect100Continue = false;
                using (Stream body = request.GetRequestStream()) body.Write(query, 0, query.Length);
                using (var response = request.GetResponse())
                using (var copy = new MemoryStream())
                {
                    response.GetResponseStream().CopyTo(copy);
                    byte[] r = copy.ToArray();
                    if (r.Length < 12 || (r[2] & 0x80) == 0 || !SameQuestion(query, r) || !Good(r)) continue;
                    r[0] = query[0];
                    r[1] = query[1];
                    return r;
                }
            }
            catch (WebException) { }
            catch (IOException) { }
        }
        return null;
    }

    byte[] AskServers(byte[] query)
    {
        byte[] q = (byte[])query.Clone(), id = new byte[2];
        var w = new Waiting { Query = q };
        do { random.GetBytes(id); q[0] = id[0]; q[1] = id[1]; } while (!waiting.TryAdd(id[0] << 8 | id[1], w));
        try
        {
            for (int i = 0; i < Waits.Length && !Good(w.Answer); i++)
            {
                try { socket.Send(q, q.Length, Servers[i % Servers.Length]); }
                catch (SocketException) { }           // no network at the moment
                catch (ObjectDisposedException) { return null; }
                if (w.Signal.Wait(Waits[i])) w.Signal.Reset();
            }
        }
        finally { Waiting x; waiting.TryRemove(id[0] << 8 | id[1], out x); }
        if (w.Answer == null) return null;
        byte[] answer = (byte[])w.Answer.Clone();
        answer[0] = query[0];
        answer[1] = query[1];
        return answer;
    }

    void Receive()
    {
        while (!closed)
        {
            try
            {
                IPEndPoint from = null;
                byte[] r = socket.Receive(ref from);
                Waiting w;
                if (r.Length < 12 || (r[2] & 0x80) == 0 || !Servers.Contains(from)) continue;
                if (!waiting.TryGetValue(r[0] << 8 | r[1], out w) || !SameQuestion(w.Query, r) || Good(w.Answer)) continue;
                w.Answer = r;
                w.Signal.Set();
            }
            catch (SocketException) { if (!closed) Thread.Sleep(10); }
            catch (ObjectDisposedException) { return; }
        }
    }

    // "Server failure" and "refused" are worth asking the other server about.
    static bool Good(byte[] answer) { return answer != null && (answer[3] & 15) != 2 && (answer[3] & 15) != 5; }

    // Protects against forged answers, together with the random id.
    public static bool SameQuestion(byte[] query, byte[] answer)
    {
        int end = 12;
        while (end < query.Length && query[end] != 0) end += query[end] + 1;
        end += 5;
        if (end > query.Length || end > answer.Length) return false;
        for (int i = 12; i < end; i++)
            if (query[i] != answer[i] && !((query[i] ^ answer[i]) == 0x20 && char.IsLetter((char)query[i]))) return false;
        return true;
    }
}

// Answers DNS queries (UDP port 53) with the reply of an unblocked server, which is
// asked on a non-standard port because providers often hijack port 53.
public sealed class DnsEngine : Engine
{
    public const string Filter = "outbound and !loopback and !impostor and udp.DstPort == 53 and udp.PayloadLength >= 12";
    // If GoodbyeDPI (priority 0) is running too, take the query before it does, and
    // deliver the reply after it, because it drops replies to queries it did not send.
    const short Priority = 1000;
    const short ReplyPriority = -1500;

    public int Answered;
    IntPtr reply;
    DnsClient client;
    public bool UsesWeb { get { return client.UsesWeb; } }
    readonly ConcurrentDictionary<IPAddress, string> names = new ConcurrentDictionary<IPAddress, string>();

    // The name this address was last looked up for, or null.
    public string NameOf(IPAddress address)
    {
        string name;
        return names.TryGetValue(address, out name) ? name : null;
    }

    [DllImport("dnsapi.dll")]
    static extern bool DnsFlushResolverCache();

    public void Start()
    {
        ThreadPool.SetMinThreads(200, 200);  // each open query holds a thread while it waits
        reply = WinDivert.Open("false", ReplyPriority, WinDivert.SendOnly);
        client = new DnsClient();
        Start(Filter, Priority);
        // Make Windows forget block page addresses it still remembers.
        DnsFlushResolverCache();
    }

    public override void Stop()
    {
        base.Stop();
        WinDivert.WinDivertClose(reply);
        client.Close();
    }

    protected override void OnPacket(byte[] packet, int length, byte[] address)
    {
        byte[] p = new byte[length], a = (byte[])address.Clone();
        Buffer.BlockCopy(packet, 0, p, 0, length);
        ThreadPool.QueueUserWorkItem(_ => Answer(p, a));
    }

    void Answer(byte[] packet, byte[] address)
    {
        byte[] query = Packet.DnsPayload(packet, packet.Length);
        byte[] answer = query == null ? null : client.Ask(query);

        uint sent;
        if (answer == null)
        {
            // Our servers are unreachable: let the original query go, so the internet keeps working.
            WinDivert.WinDivertSend(reply, packet, (uint)packet.Length, out sent, address);
            return;
        }
        string host;
        List<IPAddress> found = Addresses(answer, out host);
        if (names.Count > 5000) names.Clear();
        foreach (IPAddress x in found) names[x] = host;

        byte[] r = Packet.DnsReply(packet, answer);
        address[10] &= 0xFD;  // Outbound = 0: a packet coming in
        WinDivert.WinDivertHelperCalcChecksums(r, (uint)r.Length, address, 0);
        if (WinDivert.WinDivertSend(reply, r, (uint)r.Length, out sent, address)) Interlocked.Increment(ref Answered);
    }

    // The IPv4 and IPv6 addresses in a DNS answer, and the name that was asked for.
    public static List<IPAddress> Addresses(byte[] r, out string host)
    {
        var found = new List<IPAddress>();
        var labels = new List<string>();
        host = "";
        try
        {
            int i = 12;
            for (; r[i] != 0; i += r[i] + 1) labels.Add(Encoding.ASCII.GetString(r, i + 1, r[i]));
            host = string.Join(".", labels).ToLowerInvariant();
            i += 5;
            for (int n = (r[6] << 8) | r[7]; n > 0; n--)
            {
                while (r[i] != 0 && (r[i] & 0xC0) == 0) i += r[i] + 1;
                i += (r[i] & 0xC0) == 0xC0 ? 2 : 1;
                int type = (r[i] << 8) | r[i + 1], length = (r[i + 8] << 8) | r[i + 9];
                i += 10;
                if ((type == 1 && length == 4) || (type == 28 && length == 16))
                    found.Add(new IPAddress(r.Skip(i).Take(length).ToArray()));
                i += length;
            }
        }
        catch (IndexOutOfRangeException) { }  // damaged or cut off answer: use what was read
        catch (ArgumentException) { }
        return found;
    }

    public static byte[] Query(byte[] query, IPEndPoint server, int timeoutMs)
    {
        try
        {
            using (var c = new UdpClient(server.AddressFamily))
            {
                c.Connect(server);  // accept packets from this server only
                c.Client.ReceiveTimeout = timeoutMs;
                c.Send(query, query.Length);
                IPEndPoint from = null;
                byte[] r = c.Receive(ref from);
                bool valid = r.Length >= 12 && r[0] == query[0] && r[1] == query[1] && (r[2] & 0x80) != 0;
                return valid ? r : null;
            }
        }
        catch (SocketException) { return null; }
    }
}

// Notices sites that do not open while the program runs. It only looks at copies of the packets
// that open and close connections, so it cannot slow down or break anything.
public sealed class FailureWatcher : Engine
{
    const string ToWeb = "outbound and (tcp.DstPort == 443 or tcp.DstPort == 80)";
    public const string Filter = "!loopback and (" +
        "(" + ToWeb + " and (tcp.Syn or tcp.Fin or tcp.Rst)) or " +
        "(outbound and tcp.PayloadLength > 5 and tcp.DstPort == 443 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1) or " +
        "(inbound and tcp.Rst and (tcp.SrcPort == 443 or tcp.SrcPort == 80)))";

    sealed class Connection { public uint Seq, Ack; public int Sent; public long Start; public bool Hello; public string Site, Method; public byte[] Packet, Address; }
    readonly Dictionary<string, Connection> open = new Dictionary<string, Connection>();
    readonly SiteEngine site;
    readonly Action<string, IPAddress, string, string> failed;
    readonly Func<long> now;

    // failed: called with the site, its server, what happened and the method that was used.
    // "slow" comes first, when "no answer" is likely but not certain yet.
    public FailureWatcher(SiteEngine site, Action<string, IPAddress, string, string> failed, Func<long> now)
    {
        this.site = site; this.failed = failed; this.now = now;
    }

    // Before SiteEngine (priority -1000), to see the packets as Windows sent them.
    public void Start() { Start(Filter, 0, WinDivert.Watch); }

    protected override void OnPacket(byte[] p, int length, byte[] address)
    {
        bool outbound = (address[10] & 2) != 0, v4 = (p[0] >> 4) == 4;
        if (!v4 && p[6] != 6) return;  // IPv6 extension headers
        IPAddress server = Packet.Remote(p, outbound);
        if (Packet.IsLocal(server)) return;
        int tcp = v4 ? (p[0] & 15) * 4 : 40;
        uint seq = Packet.Read32(p, tcp + 4), ack = Packet.Read32(p, tcp + 8);
        bool syn = (p[tcp + 13] & 2) != 0, end = (p[tcp + 13] & 5) != 0;
        int a = (p[tcp] << 8) | p[tcp + 1], b = (p[tcp + 2] << 8) | p[tcp + 3];
        if (site.IsTest(SiteEngine.Key(server, outbound ? a : b))) return;
        string key = server + " " + (outbound ? a + " " + b : b + " " + a);
        lock (open) Follow(p, length, address, key, server, outbound, seq, ack, syn, end);
    }

    void Follow(byte[] p, int length, byte[] address, string key, IPAddress server, bool outbound, uint seq, uint ack, bool syn, bool end)
    {
        Connection c;
        open.TryGetValue(key, out c);
        if (end)
        {
            open.Remove(key);
            if (c == null || !c.Hello) return;
            // Nothing was received after the request: the other side cut the connection,
            // or the browser waited and gave up.
            if (!outbound && seq == c.Ack) Fail(c, server, "reset");
            if (outbound && ack == c.Ack && now() - c.Start >= 3000) Fail(c, server, "no answer");
        }
        else if (c != null && c.Seq == seq && c.Hello != syn)
        {
            // Windows sends the same packet again when no answer comes. One or two can get lost.
            c.Sent++;
            if (syn && c.Sent == 3) Fail(c, server, "unreachable");
            if (!syn && c.Sent == 3) { c.Packet = Packet.Copy(p, length); c.Address = (byte[])address.Clone(); Fail(c, server, "slow"); }
            if (!syn && c.Sent == 4) Fail(c, server, "no answer");
        }
        else
        {
            if (open.Count > 5000) open.Clear();
            string name = syn ? null : Packet.Site(p, length, server, site.NameOf);
            open[key] = new Connection { Seq = seq, Ack = ack, Sent = 1, Start = now(), Hello = !syn, Site = name, Method = site.MethodFor(name).ToString() };
        }
    }

    // Closes the connections to a site that got no answer. The browser then tries again.
    public void CloseStuck(string host)
    {
        lock (open)
            foreach (var x in open.Where(x => x.Value.Site == host && x.Value.Packet != null).ToArray())
            {
                site.Close(x.Value.Packet, x.Value.Address);
                open.Remove(x.Key);
            }
    }

    void Fail(Connection c, IPAddress server, string what)
    {
        string name = c.Site ?? site.NameOf(server);
        if (name != null) failed(name, server, what, c.Method);
    }
}

// Sites that need another method than the rest, one "site method" per line in sites.txt. The
// program adds sites itself (those lines end with "auto") and users can add their own.
public sealed class SiteMethods
{
    public const string FileName = "sites.txt";
    const string Auto = " auto";
    const int Max = 1000;
    readonly string file;
    readonly List<string> written = new List<string>();  // lines the user wrote
    readonly Dictionary<string, BypassMethod> byUser = new Dictionary<string, BypassMethod>(), found = new Dictionary<string, BypassMethod>();

    public SiteMethods(string folder)
    {
        file = Path.Combine(folder, FileName);
        foreach (string line in TextFile.Read(file))
        {
            string text = line.Trim().ToLowerInvariant();
            bool auto = text.EndsWith(Auto);
            string[] parts = (auto ? text.Substring(0, text.Length - Auto.Length) : text).Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (!auto) written.Add(line);
            if (parts.Length != 2 || !FailedSites.IsHost(parts[0])) continue;
            try { (auto ? found : byUser)[parts[0]] = BypassMethod.Parse(parts[1]); }
            catch (FormatException) { }
        }
    }

    // The sites the program found a method for.
    public Dictionary<string, string> Found { get { lock (found) return found.ToDictionary(x => x.Key, x => x.Value.ToString()); } }

    public bool NeedSyn { get { lock (found) return byUser.Values.Concat(found.Values).Any(m => m.Extra > 0); } }

    // The site's own method, or null.
    public BypassMethod For(string site)
    {
        lock (found)
        {
            BypassMethod m = ByUser(site);
            if (m == null) found.TryGetValue(site, out m);
            return m;
        }
    }

    // Lines the user wrote are also for subdomains.
    public BypassMethod ByUser(string site)
    {
        BypassMethod m = null;
        lock (found)
            for (string s = site; byUser.Count > 0 && !byUser.TryGetValue(s, out m) && s.IndexOf('.') >= 0; ) s = s.Substring(s.IndexOf('.') + 1);
        return m;
    }

    // method: null to forget the site.
    public void Set(string site, BypassMethod method)
    {
        lock (found)
        {
            if (method == null) { if (!found.Remove(site)) return; }
            else if (!FailedSites.IsHost(site) || (found.Count >= Max && !found.ContainsKey(site))) return;
            else found[site] = method;
            TextFile.Write(file, written.Concat(found.Select(x => x.Key + " " + x.Value + Auto)));
        }
    }
}

// The method picked for each network this computer was connected to.
public sealed class Networks
{
    public const string FileName = "networks.txt";
    readonly string file;
    readonly List<KeyValuePair<string, string>> known = new List<KeyValuePair<string, string>>();

    public Networks(string folder)
    {
        file = Path.Combine(folder, FileName);
        foreach (string line in TextFile.Read(file))
        {
            string[] x = line.Split(' ');
            try { if (x.Length == 2) known.Add(new KeyValuePair<string, string>(x[0], BypassMethod.Parse(x[1]).ToString())); }
            catch (FormatException) { }
        }
    }

    // The method for a network, or null if it is new.
    public string Method(string network) { return known.Where(x => x.Key == network).Select(x => x.Value).FirstOrDefault(); }

    public void Save(string network, string method)
    {
        if (network == null) return;
        known.RemoveAll(x => x.Key == network);
        known.Add(new KeyValuePair<string, string>(network, method));
        if (known.Count > 20) known.RemoveAt(0);
        TextFile.Write(file, known.Select(x => x.Key + " " + x.Value));
    }

    [DllImport("iphlpapi.dll")]
    static extern int SendARP(uint ip, uint from, byte[] mac, ref int length);

    // Tells networks apart by their router. Null if there is no network, or only a VPN.
    public static string Current()
    {
        try
        {
            foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
                foreach (IPAddress router in n.GetIPProperties().GatewayAddresses.Select(g => g.Address).Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any)))
                {
                    byte[] mac = new byte[6];
                    int length = mac.Length;
                    if (SendARP(BitConverter.ToUInt32(router.GetAddressBytes(), 0), 0, mac, ref length) != 0 || length != 6) continue;
                    // Only a fingerprint, so the file does not have the router's address.
                    using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(mac), 0, 6).Replace("-", "");
                }
        }
        catch (NetworkInformationException) { }
        return null;
    }
}

public static class TextFile
{
    public static string[] Read(string file)
    {
        try { return File.Exists(file) ? File.ReadAllLines(file) : new string[0]; }
        catch (IOException) { return new string[0]; }
        catch (UnauthorizedAccessException) { return new string[0]; }
    }

    public static void Write(string file, IEnumerable<string> lines)
    {
        try { File.WriteAllLines(file, lines); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

// Picks the methods while the program runs: one for the connection, and another one for each site
// that does not open with it. It tests with its own connections, so nothing else has to wait.
public sealed class Finder
{
    const int RetryMs = 600000;  // search again for the same site after this long
    readonly SemaphoreSlim searches = new SemaphoreSlim(4);
    readonly SiteEngine site;
    readonly SiteMethods sites;
    readonly Networks networks;
    readonly bool fixedMethod;
    readonly Action<string> say;
    readonly BlockingCollection<Action> work = new BlockingCollection<Action>();
    // Methods that opened a site in the test but are not in use, in case the browser disagrees.
    readonly Dictionary<string, Queue<string>> others = new Dictionary<string, Queue<string>>();
    readonly Dictionary<string, long> searched = new Dictionary<string, long>();
    readonly HashSet<string> notWithMethod = new HashSet<string>();
    readonly Stopwatch clock = Stopwatch.StartNew();
    public Action<string> Changed = _ => { };  // a site got another method
    string network;

    // fixedMethod: the user chose the method for the connection.
    public Finder(SiteEngine site, SiteMethods sites, Networks networks, bool fixedMethod, Action<string> say)
    {
        this.site = site; this.sites = sites; this.networks = networks; this.fixedMethod = fixedMethod; this.say = say;
    }

    public void Start()
    {
        var thread = new Thread(() =>
        {
            foreach (Action a in work.GetConsumingEnumerable())
                try { a(); }
                catch (Win32Exception) { }  // could not open the driver for a test; the rest goes on
        });
        thread.IsBackground = true;
        thread.Start();
        if (fixedMethod) return;
        NetworkChange.NetworkAddressChanged += OnNetworkChange;
        Do(CheckNetwork);
    }

    public void Stop()
    {
        NetworkChange.NetworkAddressChanged -= OnNetworkChange;
        work.CompleteAdding();
    }

    void Do(Action a)
    {
        try { work.Add(a); }
        catch (InvalidOperationException) { }  // stopped
    }

    void Later(int ms, Action a) { Task.Delay(ms).ContinueWith(_ => Do(a)); }

    // Windows reports a change several times while it connects.
    void OnNetworkChange(object sender, EventArgs e) { Later(3000, CheckNetwork); }

    void CheckNetwork()
    {
        string now = Networks.Current();
        if (now == null || now == network) return;
        network = now;
        lock (others) { searched.Clear(); others.Clear(); }
        string known = networks.Method(now);
        if (known == null) Pick();
        else if (known != site.Method.ToString()) { site.Use(BypassMethod.Parse(known)); say("Known network, method: " + known); }
    }

    void Pick()
    {
        string here = network;
        say("Checking which method suits this connection...");
        site.Testing(true);
        try
        {
            string best = SelfTest.Pick(site);
            if (best == null) { Later(60000, () => { if (network == here && networks.Method(here) == null) Pick(); }); return; }  // no internet yet
            site.Use(BypassMethod.Parse(best));
            networks.Save(here, best);
            say("Method for this connection: " + best);
        }
        finally { site.Testing(false); }
    }

    // Called by FailureWatcher. used: the method that connection had.
    public void Failed(string host, IPAddress server, string what, string used)
    {
        // An unreachable server never got the site name, so no method can help.
        if (what == "unreachable" || !FailedSites.IsHost(host) || sites.ByUser(host) != null) return;
        lock (others)
        {
            if (site.MethodFor(host).ToString() != used) return;  // an older connection
            Queue<string> next;
            long last;
            if (others.TryGetValue(host, out next))
            {
                if (what == "slow") return;
                if (next.Count > 0) { Use(host, server, next.Dequeue()); return; }
                others.Remove(host);
            }
            if (searched.TryGetValue(host, out last) && clock.ElapsedMilliseconds - last < RetryMs) return;
            if (searched.Count > 1000) searched.Clear();
            searched[host] = clock.ElapsedMilliseconds;
        }
        Task.Factory.StartNew(() =>
        {
            searches.Wait();
            try { Search(host, server); }
            catch (Win32Exception) { }
            finally { searches.Release(); }
        }, TaskCreationOptions.LongRunning);
    }

    void Use(string host, IPAddress server, string name)
    {
        BypassMethod m = BypassMethod.Parse(name);
        sites.Set(host, name == site.Method.ToString() ? null : m);
        site.Prepare(server, m);
        Do(site.Update);
        Changed(host);
        say(host + ": opens with " + name + ", reload the page if you need to");
    }

    void Search(string host, IPAddress server)
    {
        site.Testing(true);
        try
        {
            if (!SelfTest.Online(site)) { lock (others) searched.Remove(host); return; }
            string current = site.MethodFor(host).ToString();
            // What worked for other sites is the best guess.
            string[] names = new[] { current, site.Method.ToString(), "none" }
                .Concat(sites.Found.Values.GroupBy(x => x).OrderByDescending(g => g.Count()).Select(g => g.Key))
                .Concat(SelfTest.Methods.Select(x => x.Replace("+noquic", ""))).Concat(SelfTest.SiteOnly).Distinct().ToArray();
            string[] good = SelfTest.WhichOpen(site, host, server, names);
            // Twice, because a method can also work by luck.
            if (good.Length > 0) good = SelfTest.WhichOpen(site, host, server, good);
            if (good.Length == 0) { say(host + ": no method opens it"); return; }
            lock (others)
            {
                others[host] = new Queue<string>(good.Skip(1));
                if (good[0] == current) return;  // it works; only switch if the browser fails again
                Use(host, server, good[0]);
            }
            if (current != site.Method.ToString() || fixedMethod) return;
            // Several sites like this: the connection's method may have stopped working.
            lock (others)
            {
                notWithMethod.Add(host);
                if (notWithMethod.Count % 5 == 0) Do(Pick);
            }
        }
        finally { site.Testing(false); }
    }
}

// The sites FailureWatcher found, in a file next to the program. Only for the report.
public sealed class FailedSites
{
    public const string FileName = "failed-sites.txt";
    const int Max = 20;
    readonly string file;
    readonly List<KeyValuePair<string, string>> sites;

    public FailedSites(string folder)
    {
        file = Path.Combine(folder, FileName);
        sites = Load(folder);
    }

    public static List<KeyValuePair<string, string>> Load(string folder)
    {
        var found = new List<KeyValuePair<string, string>>();
        try
        {
            foreach (string line in File.ReadAllLines(Path.Combine(folder, FileName)).Take(Max))
            {
                Match m = Regex.Match(line, @"^(\S+) (reset|no answer|unreachable)$");
                if (m.Success && IsHost(m.Groups[1].Value)) found.Add(new KeyValuePair<string, string>(m.Groups[1].Value, m.Groups[2].Value));
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return found;
    }

    public static void Clear(string folder)
    {
        try { File.Delete(Path.Combine(folder, FileName)); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    public static bool IsHost(string s) { return s.Length <= 253 && Regex.IsMatch(s, @"^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z][a-z0-9-]*$"); }

    public void Add(string site, string what)
    {
        site = site.ToLowerInvariant();
        lock (sites)
        {
            if (!IsHost(site) || sites.Any(x => x.Key == site)) return;
            if (sites.Count == Max) sites.RemoveAt(0);
            sites.Add(new KeyValuePair<string, string>(site, what));
            try { File.WriteAllLines(file, sites.Select(x => x.Key + " " + x.Value)); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}

// Tries the methods on this connection and picks the first one that opens every site,
// or the one that opens the most.
public static class SelfTest
{
    // Sites that are, or have been, blocked in Turkey, and a few others filters often target.
    static readonly string[] Sites = {
        "discord.com", "discord.gg", "gateway.discord.gg", "cdn.discordapp.com",
        "www.roblox.com", "tr.rbxcdn.com", "www.wattpad.com", "pastebin.com", "imgur.com",
        "www.torproject.org", "nordvpn.com", "protonvpn.com", "windscribe.com" };
    static readonly string[] Controls = { "www.google.com", "www.cloudflare.com" };
    // For the whole connection, the safest first: the ones up to "ttl=2" opened all 50 sensitive
    // sites (banks, shops, Microsoft) in our tests, the others broke one or two of them.
    // The names on the right are the GoodbyeDPI modes they match.
    public static readonly string[] Methods = {
        "ttl=3",                                 // --set-ttl 3
        "splitname", "ttl=3+splitname", "ttl=5", "ttl=4", "ttl=6", "ttl=2",
        "ttl=5+split",                           // -5 --set-ttl 5
        "badseq+badsum+split+noquic",            // -9
        "split", "ttl=auto",
        "ttl=auto+split",                        // -5
        "ttl=auto+badseq+badsum+split+noquic" }; // everything at once
    // These break too many sites to use them for everything, but they can open a site that no
    // other method opens.
    public static readonly string[] SiteOnly = { "tlsrec", "oob", "tlsrec+split", "overlap", "md5sig", "md5sig+splitname" };
    const string BlockPage = "195.175.254.2";  // Turk Telekom
    const int TimeoutMs = 4000;
    // Sites whose server could not even be reached, so the site name was never sent.
    static readonly HashSet<string> unreachable = new HashSet<string>();

    // Short summary of the last test, for the report. No personal names, no IP addresses.
    public static string Report { get { return report.ToString(); } }
    static readonly StringBuilder report = new StringBuilder();

    // The method Run or Pick chose, or null.
    public static string Best;

    // Tests everything and writes the report. failed: sites that did not open while the program was
    // in use, with what happened. methodFor: the method a site is used with.
    public static int Run(Dictionary<string, string> failed = null, Func<string, string> methodFor = null)
    {
        Best = null;
        report.Clear();
        string other = OtherTool();
        if (other != null)
            return Result(5, other + " is running. Close it first, or the test cannot tell which program opens the sites.");

        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        failed = failed ?? new Dictionary<string, string>();
        var providerDns = ForEach(Sites.Concat(Controls).Union(failed.Keys).ToArray(), TryProviderDns);

        BypassMethod none = BypassMethod.Parse("none");
        var site = new SiteEngine(none);
        var dns = new DnsEngine();
        site.Start();
        site.Testing(true);
        dns.Start();
        try
        {
            bool dnsWorks = TestDns(dns);
            for (int i = 0; i < DnsClient.Servers.Length; i++)
                report.AppendLine(DnsClient.ServerNames[i] + ": " + (DnsEngine.Query(DnsQuery(Controls[0]), DnsClient.Servers[i], 2000) != null ? "answers" : "no answer"));

            // Keep only the sites that still do not open; the others were passing problems.
            var again = ForEach(failed.Keys.ToArray(), k => { IPAddress ip = Resolve(k); return ip == null ? NoAddress : ConnectTwice(k, ip, site, BypassMethod.Parse(methodFor(k))); });
            string[] still = failed.Keys.Where(k => !Ok(again[k])).ToArray();
            ReportList("Did not open while in use", still.Select(k => k + " (" + failed[k] + ")").ToArray());
            if (failed.Count > still.Length) report.AppendLine("Failed earlier but open now: " + (failed.Count - still.Length) + " sites");
            string[] sites = Sites.Union(still).ToArray(), hosts = sites.Concat(Controls).Distinct().ToArray();
            var ips = ForEach(hosts, Resolve);

            lock (unreachable) unreachable.Clear();
            var plain = TrySites(site, none, "none", ips, k => true);
            var wrong = hosts.Where(h => !Ok(providerDns[h])).Select(h => h + (providerDns[h] == NoAddress ? " (no address)" : Ok(plain[h]) ? " (wrong address)" : " (unclear)")).ToArray();
            ReportList("Blocked by the provider's DNS", wrong);
            if (!Controls.Any(k => Ok(plain[k])))
                return Result(3, "the control sites do not open either, check your internet connection");
            var blocked = sites.Where(s => ips[s] != null && !Ok(plain[s]) && !unreachable.Contains(s)).ToArray();
            ReportList("Blocked by address, no method can help", unreachable.ToArray());
            ReportList("Blocked by site name, or down", blocked);
            var bestResult = TryMethods(site, sites, ips, plain);
            if (!dnsWorks) return Result(4, "DNS does not work");
            if (Best == null) return Result(2, "no working method found");
            // The program is still useful then: the sites blocked by DNS do open.
            string[] closed = blocked.Where(k => !Ok(bestResult[k])).ToArray();

            int ok = 0, total = 0;
            for (int i = 0; i < 4; i++)
                foreach (string x in TrySites(site, BypassMethod.Parse(Best), null, ips).Values.Where(x => x != NoAddress)) { total++; if (Ok(x)) ok++; }
            return Result(0, Best + " | repeat test " + ok + "/" + total + (closed.Length == 0 ? "" : " | no method opens: " + string.Join(", ", closed)));
        }
        finally { dns.Stop(); site.Stop(); }
    }

    // Sets Best to the method that opens the most sites and returns its results.
    // plain: the results without a method. With them it goes on after a method that opens every site,
    // and writes everything in the report. null: it only needs a method, as fast as possible.
    static Dictionary<string, string> TryMethods(SiteEngine site, string[] sites, Dictionary<string, IPAddress> ips, Dictionary<string, string> plain)
    {
        bool all = plain != null;
        // Waiting for unreachable sites again with every method would only take time.
        lock (unreachable) foreach (string k in unreachable.Except(Controls).ToArray()) ips.Remove(k);
        sites = sites.Where(k => ips.ContainsKey(k) && ips[k] != null).ToArray();
        Best = null;
        int bestScore = -1;
        Dictionary<string, string> bestResult = null;
        foreach (string name in Methods)
        {
            // Sites that are not blocked should open with every method, so check those again.
            var result = all ? TrySites(site, BypassMethod.Parse(name), name, ips, k => Ok(plain[k])) : TrySites(site, BypassMethod.Parse(name), null, ips);
            if (!Controls.All(k => Ok(result[k]))) continue;
            int score = sites.Count(k => Ok(result[k]));
            if (score > bestScore) { bestScore = score; Best = name; bestResult = result; }
            if (!all && score == sites.Length) break;
        }
        return bestResult;
    }

    // Used while the program runs: the best method for this connection, or null without internet.
    public static string Pick(SiteEngine site)
    {
        lock (unreachable) unreachable.Clear();
        var ips = ForEach(Sites.Concat(Controls).ToArray(), Resolve);
        var plain = TrySites(site, BypassMethod.Parse("none"), null, ips);
        if (!Controls.Any(k => Ok(plain[k]))) return null;
        TryMethods(site, Sites, ips, null);
        return Best ?? "none";
    }

    public static bool Online(SiteEngine site)
    {
        return Controls.Any(k => { IPAddress ip = Resolve(k); return ip != null && Ok(Connect(k, ip, site, BypassMethod.Parse("none"))); });
    }

    // The methods that open a site. Starts a few at a time and stops soon after the first success.
    public static string[] WhichOpen(SiteEngine site, string host, IPAddress server, string[] methods)
    {
        const int AtOnce = 6;
        var good = new ConcurrentDictionary<string, bool>();
        var running = new List<Task>();
        for (int i = 0; i < methods.Length && good.Count == 0; i += AtOnce)
        {
            foreach (string name in methods.Skip(i).Take(AtOnce))
            {
                string m = name;
                running.Add(Task.Factory.StartNew(() => { if (Ok(Connect(host, server, site, BypassMethod.Parse(m)))) good[m] = true; }, TaskCreationOptions.LongRunning));
            }
            WaitFor(running, 700, () => good.Count > 0);
        }
        WaitFor(running, 2 * TimeoutMs, () => good.Count > 0);
        if (good.Count > 0) WaitFor(running, 300, () => false);
        return methods.Where(good.ContainsKey).ToArray();
    }

    static void WaitFor(List<Task> tasks, int ms, Func<bool> enough)
    {
        for (var t = Stopwatch.StartNew(); t.ElapsedMilliseconds < ms && !enough() && !tasks.All(x => x.IsCompleted); ) Thread.Sleep(20);
    }

    static int Result(int code, string text)
    {
        report.AppendLine("Result: " + text);
        Console.WriteLine("RESULT: " + text);
        return code;
    }

    static void ReportList(string title, string[] names)
    {
        string line = title + ": " + (names.Length == 0 ? "(none)" : string.Join(", ", names));
        report.AppendLine(line);
        Console.WriteLine(line);
    }

    static Dictionary<string, T> ForEach<T>(string[] hosts, Func<string, T> action)
    {
        var tasks = hosts.ToDictionary(h => h, h => Task.Factory.StartNew(() => action(h), TaskCreationOptions.LongRunning));
        return tasks.ToDictionary(x => x.Key, x => x.Value.Result);
    }

    // Other programs that change the same packets.
    public static string OtherTool()
    {
        return new[] { "goodbyedpi", "winws", "winws2", "ciadpi" }.FirstOrDefault(n => Process.GetProcessesByName(n).Length > 0);
    }

    static IPAddress[] WindowsDns()
    {
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.GetIPProperties().GatewayAddresses.Count > 0)
            .SelectMany(n => n.GetIPProperties().DnsAddresses).Distinct().ToArray();
    }

    // Runs before DnsEngine starts: does the address from the provider's DNS lead to the real site?
    static string TryProviderDns(string host)
    {
        foreach (IPAddress server in WindowsDns())
        {
            byte[] r = DnsEngine.Query(DnsQuery(host), new IPEndPoint(server, 53), 2000);
            string ip = r == null ? null : FirstA(r);
            if (ip != null) return ip == BlockPage ? Connect(host, IPAddress.Parse(ip)) : ConnectTwice(host, IPAddress.Parse(ip));
        }
        return NoAddress;
    }

    // Sends normal queries to the DNS servers Windows uses; DnsEngine should answer them.
    static bool TestDns(DnsEngine dns)
    {
        IPAddress[] servers = WindowsDns();
        int ok = 0, total = 0;
        Console.WriteLine("--- DNS");
        foreach (IPAddress server in servers)
        {
            var tasks = Sites.Concat(Controls).Select(s => Task.Factory.StartNew(() =>
            {
                var clock = Stopwatch.StartNew();
                byte[] r = DnsEngine.Query(DnsQuery(s), new IPEndPoint(server, 53), TimeoutMs);
                return new { Site = s, Ip = r == null ? null : FirstA(r), Ms = clock.ElapsedMilliseconds };
            }, TaskCreationOptions.LongRunning)).ToArray();
            Task.WaitAll(tasks);
            foreach (var t in tasks)
            {
                bool good = t.Result.Ip != null && t.Result.Ip != BlockPage;
                total++; if (good) ok++;
                Console.WriteLine("  {0,-14} {1,-20} {2} {3} {4} ms", server, t.Result.Site, good ? "OK" : "FAIL", t.Result.Ip ?? "no answer", t.Result.Ms);
            }
        }
        Console.WriteLine("  {0}/{1} correct", ok, total);
        report.AppendLine("DNS through the program: " + ok + " of " + total + " right");
        // A few timeouts can happen; it works if most answers are right.
        return total > 0 && ok >= total * 0.8 && dns.Answered >= ok;
    }

    public static byte[] DnsQuery(string host)
    {
        byte[] id = Guid.NewGuid().ToByteArray();
        var b = new List<byte> { id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (string label in host.Split('.')) { b.Add((byte)label.Length); b.AddRange(Encoding.ASCII.GetBytes(label)); }
        b.AddRange(new byte[] { 0, 0, 1, 0, 1 });
        return b.ToArray();
    }

    // The first IPv4 address in a DNS answer, or null.
    public static string FirstA(byte[] r)
    {
        string host;
        IPAddress ip = DnsEngine.Addresses(r, out host).FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork);
        return ip == null ? null : ip.ToString();
    }

    // TLS 1.3 only where Windows has it (11 and Server 2022).
    static readonly SslProtocols Tls = SslProtocols.Tls12 | (SslProtocols)(WindowsBuild >= 20348 ? 0x3000 : 0);
    public static int WindowsBuild
    {
        get
        {
            int n;
            return int.TryParse(Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild", "0") as string, out n) ? n : 0;
        }
    }

    const string NoAddress = "FAIL NoAddress";
    static bool Ok(string result) { return result.StartsWith("OK"); }

    // name: the title for the report, or null to print nothing. twice: sites that get a second try.
    static Dictionary<string, string> TrySites(SiteEngine site, BypassMethod method, string name, Dictionary<string, IPAddress> ips, Func<string, bool> twice = null)
    {
        var results = ForEach(ips.Keys.ToArray(), h => ips[h] == null ? NoAddress
            : twice != null && twice(h) ? ConnectTwice(h, ips[h], site, method) : Connect(h, ips[h], site, method));
        if (name != null)
        {
            Console.WriteLine("--- " + name);
            foreach (var x in results) Console.WriteLine("  {0,-22} {1}", x.Key, x.Value);
            string[] failed = results.Where(x => !Ok(x.Value)).Select(x => x.Key + " " + x.Value.Split(' ')[1]).ToArray();
            report.AppendLine(string.Format("  {0,-36} {1} of {2} open{3}", name, results.Count - failed.Length, results.Count,
                failed.Length == 0 ? "" : ", not: " + string.Join(", ", failed)));
        }
        return results;
    }

    // For the report: a lost packet or a busy server must not look like a block.
    static string ConnectTwice(string host, IPAddress ip, SiteEngine site = null, BypassMethod method = null)
    {
        string result = Connect(host, ip, site, method);
        if (Ok(result)) return result;
        Thread.Sleep(500);
        lock (unreachable) unreachable.Remove(host);
        return Connect(host, ip, site, method);
    }

    // Needs a valid certificate and an HTTP answer, so a block page or a reset counts as a failure.
    // site, method: test this method (null = like any other program).
    static string Connect(string host, IPAddress ip, SiteEngine site = null, BypassMethod method = null)
    {
        var clock = Stopwatch.StartNew();
        string test = null;
        try
        {
            using (var c = new TcpClient(ip.AddressFamily))
            {
                if (site != null) test = site.AddTest(c.Client, ip, method);
                bool connected = false;
                try { connected = c.ConnectAsync(ip, 443).Wait(TimeoutMs); }
                catch (AggregateException) { }
                if (!connected) { lock (unreachable) unreachable.Add(host); return "FAIL Unreachable"; }
                c.ReceiveTimeout = c.SendTimeout = TimeoutMs;
                using (var s = new SslStream(c.GetStream()))
                {
                    s.AuthenticateAsClient(host, null, Tls, false);
                    s.Write(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"));
                    byte[] b = new byte[12];
                    string answer = Encoding.ASCII.GetString(b, 0, s.Read(b, 0, b.Length));
                    return (answer.StartsWith("HTTP/") ? "OK " : "FAIL NoAnswer ") + answer + " " + clock.ElapsedMilliseconds + " ms";
                }
            }
        }
        catch (Exception e)
        {
            var cause = e.GetBaseException();
            var socket = cause as SocketException;
            return "FAIL " + (socket != null ? socket.SocketErrorCode.ToString() : cause.GetType().Name) + " " + clock.ElapsedMilliseconds + " ms";
        }
        finally { if (test != null) site.RemoveTest(test); }
    }

    // DNS over HTTPS, so the site test does not depend on DnsEngine. Asks DnsEngine's servers if that is blocked.
    static IPAddress Resolve(string host)
    {
        try
        {
            var request = (HttpWebRequest)WebRequest.Create("https://1.1.1.1/dns-query?type=A&name=" + host);
            request.Accept = "application/dns-json";
            request.Timeout = TimeoutMs;
            request.Proxy = null;
            using (var response = request.GetResponse())
            using (var reader = new StreamReader(response.GetResponseStream()))
            {
                Match m = Regex.Match(reader.ReadToEnd(), "\"type\":1,\"TTL\":\\d+,\"data\":\"([0-9.]+)\"");
                if (m.Success) return IPAddress.Parse(m.Groups[1].Value);
            }
        }
        catch (WebException) { }
        catch (IOException) { }
        foreach (IPEndPoint server in DnsClient.Servers)
        {
            byte[] r = DnsEngine.Query(DnsQuery(host), server, 2000);
            string ip = r == null ? null : FirstA(r);
            if (ip != null) return IPAddress.Parse(ip);
        }
        return null;
    }
}

// Everything together, as used by the window and by the service.
public sealed class Unblocker
{
    const string First = "ttl=3";  // until Finder has picked one
    public readonly SiteEngine Site;
    public readonly DnsEngine Dns = new DnsEngine();
    readonly FailureWatcher watcher;
    readonly Finder finder;
    bool started;

    // Users can write a method in this file to use that one on every network.
    static string MethodFile(string folder) { return Path.Combine(folder, "method.txt"); }
    public static bool IsFixed(string folder) { return File.Exists(MethodFile(folder)); }
    public static string Method(string folder)
    {
        return IsFixed(folder) ? BypassMethod.Parse(File.ReadAllText(MethodFile(folder))).ToString() : new Networks(folder).Method(Networks.Current() ?? "") ?? First;
    }

    // say: gets the news for the user.
    public Unblocker(Action<Exception> failed, Action<string> say)
    {
        string folder = AppDomain.CurrentDomain.BaseDirectory;
        var sites = new SiteMethods(folder);
        var failures = new FailedSites(folder);
        Site = new SiteEngine(BypassMethod.Parse(Method(folder))) { NameOf = Dns.NameOf, Sites = sites };
        Site.Failed = Dns.Failed = failed;
        finder = new Finder(Site, sites, new Networks(folder), IsFixed(folder), say);
        var clock = Stopwatch.StartNew();
        watcher = new FailureWatcher(Site, (host, server, what, used) =>
        {
            if (what != "slow") failures.Add(host, what);
            finder.Failed(host, server, what, used);
        }, () => clock.ElapsedMilliseconds);
        finder.Changed = watcher.CloseStuck;
    }

    public void Start() { Site.Start(); Dns.Start(); watcher.Start(); finder.Start(); started = true; }
    public void Stop() { if (started) { finder.Stop(); watcher.Stop(); Dns.Stop(); Site.Stop(); } }
}

public sealed class BackgroundService : ServiceBase
{
    public const string Name = "TenkisUnblock";
    Unblocker unblocker;

    public BackgroundService() { ServiceName = Name; }

    protected override void OnStart(string[] args)
    {
        unblocker = new Unblocker(e =>
        {
            EventLog.WriteEntry("Packet capture stopped: " + e.Message, EventLogEntryType.Error);
            Environment.Exit(1);  // an error exit makes Windows restart the service
        }, _ => { });
        unblocker.Start();
    }

    protected override void OnStop() { unblocker.Stop(); }
}

// The window: explains what the program does and works for as long as it is open.
public static class Window
{
    delegate bool ControlHandler(int type);
    [DllImport("kernel32.dll")]
    static extern bool SetConsoleCtrlHandler(ControlHandler handler, bool add);

    // Kept in a field so the garbage collector does not free the callback Windows uses.
    static readonly ControlHandler onClose = type => { Shutdown(); return false; };
    static Unblocker unblocker;
    static bool pausedService;
    static int closed;
    static volatile Exception error;
    static readonly ConcurrentQueue<string> news = new ConcurrentQueue<string>();
    const string WindowName = @"Global\TenkisUnblockWindow";

    public const string Version = "1.2";
    const string ReportPage = "https://github.com/Tenkis/tenkis-unblock/issues/new?title=";

    const string Intro = @"
  ============================================================
   Tenki's Unblock  -  opens blocked websites
  ============================================================

   What it does
     - Gets past DNS blocks: looks up site addresses on an
       unblocked DNS server instead of your provider's.
     - Gets past site name blocks: changes how the first packet
       of each connection is sent, so filters can't read it.
     - Chooses the method that suits your connection. If a site
       does not open, it looks for another method for that site.

   What it does not do
     - It is not a VPN. It does not hide your IP address or send
       your traffic through another server.
     - It does not change your Windows settings. Close this
       window and everything is back to how it was.
";

    public static int Run()
    {
        Console.Title = "Tenki's Unblock";
        Console.WriteLine(Intro);
        bool first;
        using (new Mutex(true, WindowName, out first))
        {
            if (!first) return Fail("Tenki's Unblock is already open in another window.");
            string other = SelfTest.OtherTool();
            if (other != null) return Fail(other + " is running. Close it and open this program again.");
            try
            {
                SetConsoleCtrlHandler(onClose, true);
                pausedService = PauseService();
                StartEngines();
            }
            catch (Win32Exception e) { return Fail("Could not open the packet driver (WinDivert): " + e.Message, true); }
            catch (System.ServiceProcess.TimeoutException) { return Fail("The background service did not stop in time. Try again."); }
            catch (FormatException) { return Fail("method.txt is damaged. Delete it and open the program again."); }

            var clock = Stopwatch.StartNew();
            while (error == null)
            {
                Unblocker u = unblocker;
                if (u == null) return 0;  // the window is closing
                string line;
                while (news.TryDequeue(out line)) Console.WriteLine("\r   " + line.PadRight(72));
                Console.Write("\r   Time {0:hh\\:mm\\:ss}   |   DNS lookups: {1}   |   Site connections: {2}   ",
                    clock.Elapsed, u.Dns.Answered, u.Site.Handled);
                Thread.Sleep(1000);
            }
            Console.WriteLine();
            return Fail("Packet capture stopped: " + error.Message, true);
        }
    }

    static void StartEngines()
    {
        var u = new Unblocker(e => error = e, news.Enqueue);
        u.Start();
        unblocker = u;
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("   RUNNING  (method: " + u.Site.Method + ")");
        Console.ResetColor();
        Console.WriteLine("   Keep this window open. Close it to stop.");
        if (pausedService)
            Console.WriteLine("   The background service takes over again when you close this window.");
        Console.WriteLine("   If something does not work, open \"Report a problem\" in the Start menu.");
        Console.WriteLine();
    }

    static void StopEngines()
    {
        Unblocker u = Interlocked.Exchange(ref unblocker, null);
        if (u != null) u.Stop();
    }

    // Runs the self test without its long output.
    static int Quiet(Func<int> test)
    {
        TextWriter screen = Console.Out;
        Console.SetOut(TextWriter.Null);
        try { return test(); }
        finally { Console.SetOut(screen); }
    }

    // Opened by send-feedback.cmd or from the Start menu. Asks a few questions, tests the connection and prepares a
    // report. The user posts it on GitHub; the program itself sends nothing.
    public static int Feedback()
    {
        Console.Title = "Tenki's Unblock - report a problem";
        Console.WriteLine("\n   Tenki's Unblock  -  report a problem\n");
        bool first;
        using (var window = new Mutex(true, WindowName, out first))
        {
            if (!first)
            {
                Console.WriteLine("   Close the Tenki's Unblock window to continue...\n");
                try { window.WaitOne(); } catch (AbandonedMutexException) { }
            }
            string other = SelfTest.OtherTool();
            if (other != null) return Fail(other + " is running. Close it and try again.");
            SetConsoleCtrlHandler(onClose, true);
            try { WriteReport(); }
            catch (System.ServiceProcess.TimeoutException) { return Fail("The background service did not stop in time. Try again."); }
            return 0;
        }
    }

    static void WriteReport()
    {
        Console.WriteLine("   Nothing is sent now. You see the report first and post it yourself.\n");
        bool works = Ask("Does it work for you? (y/n)", "Please type y or n.",
            a => a.StartsWith("y", StringComparison.OrdinalIgnoreCase) || a.StartsWith("n", StringComparison.OrdinalIgnoreCase)).StartsWith("y", StringComparison.OrdinalIgnoreCase);
        string provider = Ask("Your internet provider", "Please type the company you get your internet from.", a => a.Any(char.IsLetter));
        string comment = Ask(works ? "Comments or ideas (Enter to skip)" : "Which site or what problem? (Enter to skip)");

        Console.WriteLine("\n   Testing your connection. This can take a minute or two...\n");
        string own = AppDomain.CurrentDomain.BaseDirectory, method;
        try { method = Unblocker.Method(own); } catch (FormatException) { method = "none"; }
        string test;
        pausedService = PauseService();
        // Sites the window and the background service saw failing.
        string[] folders = new[] { own, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), BackgroundService.Name) }
            .Select(f => Path.GetFullPath(f).TrimEnd('\\')).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var failed = new Dictionary<string, string>();
        foreach (string folder in folders)
        {
            foreach (var x in FailedSites.Load(folder)) failed[x.Key] = x.Value;
            FailedSites.Clear(folder);
        }
        // Sites the program found another method for.
        var found = new Dictionary<string, string>();
        foreach (string folder in folders) foreach (var x in new SiteMethods(folder).Found) found[x.Key] = x.Value;
        try
        {
            Quiet(() => SelfTest.Run(failed, k => found.ContainsKey(k) ? found[k] : method));
            test = SelfTest.Report;
            // The current method does not work: use the best one from now on.
            if (!works && SelfTest.Best != null) foreach (string folder in folders.Where(Directory.Exists)) new Networks(folder).Save(Networks.Current(), SelfTest.Best);
        }
        catch (Win32Exception e) { test = "Packet driver (WinDivert) error " + e.NativeErrorCode + "\r\n"; }
        finally { ResumeService(); }

        string text = string.Join("\r\n",
            "```",
            "Works: " + (works ? "yes" : "no"),
            "Provider: " + provider,
            "Comment: " + comment,
            "",
            "Tenki's Unblock " + Version + ", Windows build " + SelfTest.WindowsBuild + ", method " + method,
            "Sites with their own method: " + (found.Count == 0 ? "(none)" : string.Join(", ", found.Select(x => x.Key + " " + x.Value))),
            test + "```", "");
        string file = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "report.txt");
        File.WriteAllText(file, text, new UTF8Encoding(true));
        Copy(text);

        Console.WriteLine(text);
        Console.WriteLine("   The report is copied, and saved as report.txt next to the program.");
        Console.WriteLine("   Press Enter to open the report page on GitHub, then press Ctrl+V there and");
        Console.WriteLine("   submit it. Press any other key to close.\n");
        if (Console.ReadKey(true).Key == ConsoleKey.Enter)
            // Through Explorer, so the browser does not run as administrator.
            Process.Start("explorer.exe", "\"" + ReportPage + (works ? "Works" : "Does%20not%20work") + "\"");
    }

    // valid: asks again, after the hint, until the answer is valid.
    static string Ask(string question, string hint = null, Func<string, bool> valid = null)
    {
        for (; ; )
        {
            Console.Write("   " + question + ": ");
            string answer = Console.ReadLine();
            if (answer == null) return "-";  // the window is closing
            answer = answer.Trim();
            if (valid == null || valid(answer)) return answer == "" ? "-" : answer;
            Console.WriteLine("   " + hint);
        }
    }

    static void Copy(string text)
    {
        var info = new ProcessStartInfo("clip.exe") { UseShellExecute = false, RedirectStandardInput = true };
        using (Process p = Process.Start(info))
        {
            byte[] b = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(text)).ToArray();
            p.StandardInput.BaseStream.Write(b, 0, b.Length);
            p.StandardInput.Close();
            p.WaitForExit(3000);
        }
    }

    // If the service is installed, do not run both at once. It is started again on close.
    static bool PauseService()
    {
        using (var s = ServiceController.GetServices().FirstOrDefault(x => x.ServiceName == BackgroundService.Name))
        {
            if (s == null) return false;
            // It may still be starting if the window was closed a moment ago.
            if (s.Status == ServiceControllerStatus.StartPending) s.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
            if (s.Status != ServiceControllerStatus.Running) return false;
            s.Stop();
            s.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10));
            return true;
        }
    }

    static void Shutdown()
    {
        if (Interlocked.Exchange(ref closed, 1) != 0) return;
        StopEngines();
        ResumeService();
    }

    static void ResumeService()
    {
        if (!pausedService) return;
        pausedService = false;
        using (var s = new ServiceController(BackgroundService.Name)) s.Start();
    }

    static int Fail(string message, bool canReport = false)
    {
        Shutdown();
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine("   " + message);
        Console.ResetColor();
        if (canReport) Console.WriteLine("   Open \"Report a problem\" in the Start menu, so it can be fixed.");
        Console.WriteLine("   Press any key to close.");
        if (!Console.IsInputRedirected) Console.ReadKey(true);
        return 1;
    }
}

public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "test")
        {
            try { return SelfTest.Run(); }
            catch (Win32Exception e) { Console.WriteLine("ERROR: could not open WinDivert: " + e.Message); return 1; }
        }
        if (args.Length == 1 && args[0] == "feedback") return Window.Feedback();
        if (Environment.UserInteractive) return Window.Run();
        ServiceBase.Run(new BackgroundService());
        return 0;
    }
}
