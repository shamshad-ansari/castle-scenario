#!/bin/bash
# SAFE CGI (negative control): its shebang runs the distro's patched /bin/bash, which rejects the
# Shellshock function-import injection. The same request that pops victim.cgi does nothing here.
# Native equivalent of Vulhub's bash/CVE-2014-6271 safe.cgi.
echo "Content-type: text/html"
echo ""
echo '<html>'
echo '<head>'
echo '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">'
echo '<title>Bash ShellShock</title>'
echo '</head>'
echo '<body>'
echo '<p>'
echo 'Hello world'
echo '</p>'
echo '</body>'
echo '</html>'
exit 0
