# Demo GIF for the README. Regenerate with the proxy running on 127.0.0.1:8080
# (make run) from the repository root:
#
#   vhs docs/demo.tape
#
# It switches the preset to safari through the management API and back to chrome.

Output docs/assets/demo.gif

Require curl
Require jq

Set Shell "bash"
Set FontSize 16
Set Width 1520
Set Height 540
Set Padding 24
Set TypingSpeed 18ms
Set Theme "Catppuccin Mocha"
Set WaitTimeout 20s
Set WaitPattern /^\$ ?$/

Hide
Type "export PS1='$ ' && clear"
Enter
Type `curl -s -X POST 127.0.0.1:8081/api/config -d '{"tls_preset":"chrome","user_agent":"auto"}' > /dev/null && clear`
Enter
Wait
Show

Type "# curl on its own: obviously not a browser"
Enter
Type "curl -s https://tls.peet.ws/api/all | jq '{ja4:.tls.ja4, ua:.user_agent}'"
Enter
Wait
Sleep 2s

Type "# through impersonate-proxy: Chrome 158 in TLS, HTTP/2 and headers"
Enter
Type "curl -s -x 127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all | jq '{ja4:.tls.ja4, h2:.http2.akamai_fingerprint, ua:.user_agent}'"
Enter
Wait
Sleep 3s

Type "# switch to Safari at runtime, no restart"
Enter
Type `curl -s -X POST 127.0.0.1:8081/api/config -d '{"tls_preset":"safari"}' > /dev/null`
Enter
Wait
Type "curl -s -x 127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all | jq '{ja4:.tls.ja4, h2:.http2.akamai_fingerprint, ua:.user_agent}'"
Enter
Wait
Sleep 5s

Hide
Type `curl -s -X POST 127.0.0.1:8081/api/config -d '{"tls_preset":"chrome"}' > /dev/null`
Enter
Wait
