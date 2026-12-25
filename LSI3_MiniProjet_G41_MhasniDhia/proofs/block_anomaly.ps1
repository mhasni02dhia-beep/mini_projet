Import-Module NetSecurity
New-NetFirewallRule -DisplayName 'FSS_LSI3_G41_Block_8141' -Direction Outbound -Action Block -Protocol TCP -RemoteAddress '127.0.0.1' -RemotePort 8141 -Profile Any
