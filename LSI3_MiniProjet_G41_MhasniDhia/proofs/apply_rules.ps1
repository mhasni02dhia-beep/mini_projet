# Regles generees par firewall_manager.py
Import-Module NetSecurity

New-NetFirewallRule -DisplayName 'FSS_LSI3_G41_python_exe_Allow_8041' -Direction Outbound -Action Allow -Protocol TCP -RemoteAddress '127.0.0.1' -RemotePort 8041 -Profile Any
