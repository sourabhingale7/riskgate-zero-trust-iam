<#
.SYNOPSIS
    Export real certificates to disk, so the "Load certificate file..." path can be
    demonstrated without needing a network connection at the time.

.DESCRIPTION
    Fetches the certificate each host actually serves and writes it as DER (.cer).
    These are public test certificates from badssl.com plus a live production site;
    nothing private is exported and no private key is ever involved -- a served
    certificate is public by construction.

    Re-run to refresh. The badssl.com certificates are reissued periodically, so the
    dates in a committed copy will drift.
#>

$ErrorActionPreference = 'Stop'

$hosts = @(
    @{ Host = 'expired.badssl.com';        File = 'expired.cer' }
    @{ Host = 'self-signed.badssl.com';    File = 'self-signed.cer' }
    @{ Host = 'untrusted-root.badssl.com'; File = 'untrusted-root.cer' }
    @{ Host = 'github.com';                File = 'healthy-github.cer' }
)

foreach ($h in $hosts) {
    $path = Join-Path $PSScriptRoot $h.File
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient($h.Host, 443)
        $callback = [System.Net.Security.RemoteCertificateValidationCallback] { $true }
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $callback)
        $ssl.AuthenticateAsClient($h.Host)

        $der = $ssl.RemoteCertificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
        [System.IO.File]::WriteAllBytes($path, $der)

        "  wrote {0,-22} from {1}" -f $h.File, $h.Host
    }
    catch {
        "  SKIP  {0,-22} {1}" -f $h.File, $_.Exception.Message
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        if ($tcp) { $tcp.Dispose() }
    }
}
