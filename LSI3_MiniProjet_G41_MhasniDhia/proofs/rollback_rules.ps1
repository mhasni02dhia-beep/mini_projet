# Suppression des regles du projet
Import-Module NetSecurity

Remove-NetFirewallRule -DisplayName 'FSS_LSI3_G41_python_exe_Allow_8041' -ErrorAction SilentlyContinue
