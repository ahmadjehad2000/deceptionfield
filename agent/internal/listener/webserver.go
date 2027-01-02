package listener

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// What nginx, Apache and IIS say themselves: their headers, in their order, and
// the pages they write for what is not there. The web decoy claims to be one of
// them (Persona.HTTPServer), and a scanner compares.

type webServer struct {
	name string // the Server header
	host string // and port, where the page of an error names them
	port int
	at   string // how the client reached it: http://files.example:8080
}

// webServerOf is the server that a connection to this decoy meets.
func (h hit) webServerOf(c net.Conn, host string) webServer {
	s := webServer{name: h.persona().HTTPServer}
	if a, ok := c.LocalAddr().(*net.TCPAddr); ok {
		s.host, s.port = a.IP.String(), a.Port
	}
	s.at = "http://"
	if h.greet != nil {
		s.at = "https://"
	}
	if host != "" {
		s.at += printable([]byte(host), 120)
	} else {
		s.at += net.JoinHostPort(s.host, strconv.Itoa(s.port))
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if host != "" {
		s.host = printable([]byte(host), 120)
	}
	return s
}

func (s webServer) nginx() bool { return strings.HasPrefix(s.name, "nginx") }
func (s webServer) iis() bool   { return strings.HasPrefix(s.name, "Microsoft-IIS") }

// answer is a whole response: status like "200 OK", more headers like
// "Allow: GET\r\n". Without a body when the request was a HEAD.
func (s webServer) answer(status, ctype, more, body string, head bool) string {
	out := s.head(status, ctype, more, "Content-Length: "+strconv.Itoa(len(body))+"\r\n")
	if !head {
		out += body
	}
	return out
}

func (s webServer) head(status, ctype, more, length string) string {
	server, date := "Server: "+s.name+"\r\n", "Date: "+time.Now().UTC().Format(http.TimeFormat)+"\r\n"
	kind, end := "Content-Type: "+ctype+"\r\n", "Connection: close\r\n"
	out := "HTTP/1.1 " + status + "\r\n"
	switch {
	case s.nginx():
		out += server + date + kind + length + end + more
	case s.iis():
		out += length + kind + more + server + date + end
	default:
		out += date + server + more + length + end + kind
	}
	return out + "\r\n"
}

// page is what the server itself writes for a status that is an error.
func (s webServer) page(status string) (ctype, body string) {
	code, words, _ := strings.Cut(status, " ")
	switch {
	case s.nginx():
		title := status
		if code == "405" {
			title, words = "405 Not Allowed", "Not Allowed"
		} else if code == "503" {
			title = "503 Service Temporarily Unavailable"
		}
		return "text/html", fmt.Sprintf("<html>\r\n<head><title>%[1]s</title></head>\r\n<body>\r\n<center><h1>%[1]s</h1></center>\r\n<hr><center>%[2]s</center>\r\n</body>\r\n</html>\r\n", title, s.name)
	case s.iis():
		if code == "404" || code == "410" {
			return "text/html", strings.ReplaceAll(iisNotFound, "\n", "\r\n")
		}
		return "text/html; charset=us-ascii", fmt.Sprintf("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\"\"http://www.w3.org/TR/html4/strict.dtd\">\r\n<HTML><HEAD><TITLE>%[1]s</TITLE>\r\n"+
			"<META HTTP-EQUIV=\"Content-Type\" Content=\"text/html; charset=us-ascii\"></HEAD>\r\n<BODY><h2>%[1]s%[2]s</h2>\r\n<hr><p>HTTP Error %[3]s. %[4]s</p>\r\n</BODY></HTML>\r\n",
			words, map[string]string{"400": " - Invalid Verb"}[code], code, map[string]string{"400": "The request verb is invalid.", "503": "The service is unavailable.", "405": "The HTTP verb used to access this page is not allowed."}[code])
	}
	text := map[string]string{
		"400": "<p>Your browser sent a request that this server could not understand.<br />\n</p>\n",
		"404": "<p>The requested URL was not found on this server.</p>\n",
		"405": "<p>The requested method is not allowed for this URL.</p>\n",
		"410": "<p>The requested resource is no longer available on this server and there is no forwarding address.\nPlease remove all references to this resource.</p>\n",
		"503": "<p>The server is temporarily unable to service your\nrequest due to maintenance downtime or capacity\nproblems. Please try again later.</p>\n",
	}[code]
	sign := ""
	if !strings.Contains(s.name, "Rocky") { // Debian and Ubuntu switch the signature on, Red Hat's do not.
		sign = fmt.Sprintf("<hr>\n<address>%s Server at %s Port %d</address>\n", s.name, html.EscapeString(s.host), s.port)
	}
	return "text/html; charset=iso-8859-1", fmt.Sprintf("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>%s</title>\n</head><body>\n<h1>%s</h1>\n%s%s</body></html>\n", status, words, text, sign)
}

// moved sends the client on to another address of this server, as each does who
// asks for a folder without the slash at its end.
func (s webServer) moved(to string, head bool) string {
	to = s.at + to
	more := "Location: " + to + "\r\n"
	switch {
	case s.nginx():
		ctype, body := s.page("301 Moved Permanently")
		return s.answer("301 Moved Permanently", ctype, more, body, head)
	case s.iis():
		return s.answer("301 Moved Permanently", "text/html; charset=UTF-8", more, "<head><title>Document Moved</title></head>\n<body><h1>Object Moved</h1>This document may be found <a HREF=\""+html.EscapeString(to)+"\">here</a></body>", head)
	}
	ctype, body := s.page("301 Moved Permanently")
	body = strings.Replace(body, "<h1>Moved Permanently</h1>\n", "<h1>Moved Permanently</h1>\n<p>The document has moved <a href=\""+html.EscapeString(to)+"\">here</a>.</p>\n", 1)
	return s.answer("301 Moved Permanently", ctype, more, body, head)
}

// refuse is the whole answer for an error.
func (s webServer) refuse(status, more string, head bool) string {
	ctype, body := s.page(status)
	if s.iis() && strings.HasPrefix(status, "400") { // Windows' own web layer, before IIS sees it.
		s.name = "Microsoft-HTTPAPI/2.0"
		return "HTTP/1.1 " + status + "\r\nContent-Type: " + ctype + "\r\nServer: " + s.name + "\r\nDate: " + time.Now().UTC().Format(http.TimeFormat) +
			"\r\nConnection: close\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	}
	return s.answer(status, ctype, more, body, head)
}

const iisNotFound = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1"/>
<title>404 - File or directory not found.</title>
<style type="text/css">
<!--
body{margin:0;font-size:.7em;font-family:Verdana, Arial, Helvetica, sans-serif;background:#EEEEEE;}
fieldset{padding:0 15px 10px 15px;} 
h1{font-size:2.4em;margin:0;color:#FFF;}
h2{font-size:1.7em;margin:0;color:#CC0000;} 
h3{font-size:1.2em;margin:10px 0 0 0;color:#000000;} 
#header{width:96%;margin:0 0 0 0;padding:6px 2% 6px 2%;font-family:"trebuchet MS", Verdana, sans-serif;color:#FFF;
background-color:#555555;}
#content{margin:0 0 0 2%;position:relative;}
.content-container{background:#FFF;width:96%;margin-top:8px;padding:10px;position:relative;}
-->
</style>
</head>
<body>
<div id="header"><h1>Server Error</h1></div>
<div id="content">
 <div class="content-container"><fieldset>
  <h2>404 - File or directory not found.</h2>
  <h3>The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable.</h3>
 </fieldset></div>
</div>
</body>
</html>
`

// plainOnTLS answers plain HTTP on the port for HTTPS. IIS hangs up.
func (s webServer) plainOnTLS() string {
	const nginx, apache = "The plain HTTP request was sent to HTTPS port", "Reason: You're speaking plain HTTP to an SSL-enabled server port.<br />\n Instead use the HTTPS scheme to access this URL, please.<br />\n</p>"
	ctype, body := s.page("400 Bad Request")
	switch {
	case s.iis():
		return ""
	case s.nginx():
		body = strings.Replace(strings.Replace(body, "<title>400 Bad Request<", "<title>400 "+nginx+"<", 1), "</h1></center>\r\n", "</h1></center>\r\n<center>"+nginx+"</center>\r\n", 1)
	default:
		body = strings.Replace(body, "\n</p>", "\n"+apache, 1)
	}
	return s.answer("400 Bad Request", ctype, "", body, false)
}
