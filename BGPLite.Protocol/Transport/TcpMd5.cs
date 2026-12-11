using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace BGPLite.Protocol.Transport;

/// <summary>
/// TCP MD5 Signature Option (RFC 2385) — per-peer socket option plumbing for Linux kernels
/// (<c>TCP_MD5SIG</c>, opt 14). Every non-Linux arm/clear attempt throws
/// <see cref="PlatformNotSupportedException"/>.
/// </summary>
public static class TcpMd5
{
    private const int IpprotoTcp = 6;
    private const int LinuxTcpMd5Sig = 14;
    private const int MaxKeyBytes = 80;
    private const int SockaddrStorageSize = 128;
    private const int TcpMd5SigStructSize = SockaddrStorageSize + 2 + 2 + 4 + MaxKeyBytes;

    /// <summary>Whether this platform can enforce TCP-MD5 (Linux only).</summary>
    public static bool IsSupported => OperatingSystem.IsLinux();

    /// <summary>UTF-8 byte length limit of the shared key (Linux <c>tcpm_key[80]</c>).</summary>
    public const int PasswordMaxBytes = MaxKeyBytes;

    /// <summary>Attaches the shared key for <paramref name="peer"/> to <paramref name="socket"/>.</summary>
    public static void Apply(Socket socket, IPAddress peer, ReadOnlySpan<byte> key)
        => Apply(socket, new IPEndPoint(peer, 0), key);

    /// <summary>Attaches the shared key for <paramref name="peer"/> endpoint to <paramref name="socket"/>.</summary>
    public static void Apply(Socket socket, IPEndPoint peer, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(peer);
        if (key.IsEmpty || key.Length > MaxKeyBytes)
            throw new ArgumentException($"TCP-MD5 key must be 1..{MaxKeyBytes} bytes.", nameof(key));

        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("TCP-MD5 (RFC 2385) is supported on Linux only.");

        Span<byte> option = stackalloc byte[TcpMd5SigStructSize];
        try
        {
            WriteLinuxTcpMd5Sig(peer, key, option);
            socket.SetRawSocketOption(IpprotoTcp, LinuxTcpMd5Sig, option);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(option);
        }
    }

    /// <summary>Removes the key for <paramref name="peer"/> from <paramref name="socket"/>.</summary>
    public static void Clear(Socket socket, IPAddress peer)
        => Clear(socket, new IPEndPoint(peer, 0));

    /// <summary>Removes the key for <paramref name="peer"/> endpoint from <paramref name="socket"/>.</summary>
    public static void Clear(Socket socket, IPEndPoint peer)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(peer);

        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("TCP-MD5 (RFC 2385) is supported on Linux only.");

        Span<byte> option = stackalloc byte[TcpMd5SigStructSize];
        try
        {
            WriteLinuxTcpMd5Sig(peer, ReadOnlySpan<byte>.Empty, option);
            socket.SetRawSocketOption(IpprotoTcp, LinuxTcpMd5Sig, option);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(option);
        }
    }

    private static void WriteLinuxTcpMd5Sig(IPEndPoint peer, ReadOnlySpan<byte> key, Span<byte> destination)
    {
        destination.Clear();
        WriteSockaddr(peer, destination[..SockaddrStorageSize]);
        // tcpm_keylen is host-endian u16 at offset 130 (after 2-byte __tcpm_pad1).
        BitConverter.TryWriteBytes(destination.Slice(SockaddrStorageSize + 2, 2), (ushort)key.Length);
        key.CopyTo(destination.Slice(SockaddrStorageSize + 8, key.Length));
    }

    internal static void WriteSockaddr(IPEndPoint peer, Span<byte> destination)
    {
        destination.Clear();
        var port = (ushort)peer.Port;
        var isV4 = peer.Address.AddressFamily == AddressFamily.InterNetwork;
        if (isV4)
        {
            BitConverter.TryWriteBytes(destination[..2], AfInet);
            destination[2] = (byte)(port >> 8);
            destination[3] = (byte)port;
            peer.Address.TryWriteBytes(destination.Slice(4, 4), out _);
        }
        else
        {
            BitConverter.TryWriteBytes(destination[..2], AfInet6);
            destination[2] = (byte)(port >> 8);
            destination[3] = (byte)port;
            peer.Address.TryWriteBytes(destination.Slice(8, 16), out _);
            // sin6_scope_id (host-endian u32 at offset 24) for link-local IPv6 peers.
            if (peer.Address.ScopeId != 0)
                BitConverter.TryWriteBytes(destination.Slice(24, 4), (uint)peer.Address.ScopeId);
        }
    }

    private const ushort AfInet = 2;

    private const ushort AfInet6 = 10;

    /// <summary>True when <paramref name="password"/> would be accepted as a TCP-MD5 key.</summary>
    public static bool IsValidPassword(string? password) =>
        !string.IsNullOrEmpty(password) &&
        Encoding.UTF8.GetByteCount(password) is >= 1 and <= MaxKeyBytes;

    /// <summary>Encodes a validated password to its wire key bytes.</summary>
    public static byte[] KeyBytes(string password) => Encoding.UTF8.GetBytes(password);
}
