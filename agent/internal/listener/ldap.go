package listener

import (
	"fmt"
	"strings"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// The LDAP decoy (port 389), as a domain controller answers before a bind:
// the rootDSE to an anonymous search, operationsError to any other search,
// invalidCredentials to a simple bind, and NTLM through SASL (GSS-SPNEGO) or
// Microsoft's Sicily bind until the client's AUTHENTICATE.

const (
	ldapSuccess            = 0
	ldapOperationsError    = 1
	ldapInvalidCredentials = 49
	ldapSaslInProgress     = 14
)

func readLDAP(cv *conv) ([]byte, error) {
	if err := cv.round(); err != nil {
		return nil, err
	}
	msg, err := readDER(cv)
	if err != nil || len(msg) == 0 || msg[0] != 0x30 {
		return nil, errBER
	}
	return msg, nil
}

func ldapResult(id []byte, op byte, code int, matched, diagnostic string, extra ...[]byte) []byte {
	parts := [][]byte{der(0x0a, []byte{byte(code)}), der(0x04, []byte(matched)), der(0x04, []byte(diagnostic))}
	parts = append(parts, extra...)
	return der(0x30, der(0x02, id), der(op, parts...))
}

func rootDSE(id []byte, domain, host string) []byte {
	base := "DC=" + strings.ToLower(domain) + ",DC=local"
	dns := strings.ToLower(host) + "." + strings.ToLower(domain) + ".local"
	attr := func(name string, values ...string) []byte {
		var vals [][]byte
		for _, v := range values {
			vals = append(vals, der(0x04, []byte(v)))
		}
		return der(0x30, der(0x04, []byte(name)), der(0x31, vals...))
	}
	entry := der(0x64, der(0x04, nil), der(0x30,
		attr("defaultNamingContext", base),
		attr("rootDomainNamingContext", base),
		attr("namingContexts", base, "CN=Configuration,"+base, "CN=Schema,CN=Configuration,"+base),
		attr("dnsHostName", dns),
		attr("ldapServiceName", strings.ToLower(domain)+".local:"+strings.ToLower(host)+"$@"+strings.ToUpper(domain)+".LOCAL"),
		attr("supportedLDAPVersion", "3", "2"),
		attr("supportedSASLMechanisms", "GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"),
		attr("domainFunctionality", "7"), attr("forestFunctionality", "7"), attr("domainControllerFunctionality", "7"),
		attr("isGlobalCatalogReady", "TRUE")))
	return append(der(0x30, der(0x02, id), entry), ldapResult(id, 0x65, ldapSuccess, "", "")...)
}

// ldapSays is a directory server's complaint. It ends in the build of its
// Windows, in hexadecimal.
func ldapSays(text string, p *Persona) string { return fmt.Sprintf("%s, v%x", text, p.WinBuild) }

const ldapNeedsBind = "000004DC: LdapErr: DSID-0C090A5C, comment: In order to perform this operation a successful bind must be completed on the connection., data 0"

func serveLDAP(cv *conv, h hit) *wire.Detail {
	domain, host := names(h.p.listener.Banner, cv.persona())
	ntlm := newNTLM(h.p.listener.Banner, cv.persona())
	var cred *wire.Credential
	var ops []string
	f := map[string]string{}
	tool := ""
	finish := func() *wire.Detail {
		f["operations"] = strings.Join(ops, ",")
		d := cv.detail(facts("operations", f["operations"], "base", f["base"], "mechanism", f["mechanism"],
			"version", f["version"]), fingerprint("ldap", strings.Join(ops, ","), f["version"], f["mechanism"], tool))
		d.Credential = cred
		return d
	}
	for {
		msg, err := readLDAP(cv)
		if err != nil {
			return finish()
		}
		parts, err := children(func() []byte { t, _, _ := readTLV(msg); return t.value }())
		if err != nil || len(parts) < 2 || parts[0].tag != 0x02 {
			return finish()
		}
		id, op := parts[0].value, parts[1]
		switch op.tag {
		case 0x60: // BindRequest
			ops = append(ops, "bind")
			fields, _ := children(op.value)
			if len(fields) < 3 {
				return finish()
			}
			f["version"] = fmt.Sprint(berInt(fields[0].value))
			name, auth := string(fields[1].value), fields[2]
			switch auth.tag {
			case 0x80: // simple
				if name == "" && len(auth.value) == 0 {
					f["mechanism"] = "anonymous"
					if cv.write(ldapResult(id, 0x61, ldapSuccess, "", "")) != nil {
						return finish()
					}
					continue
				}
				f["mechanism"] = "simple"
				cred = protoCredential("ldap-simple", name, auth.value)
				cv.write(ldapResult(id, 0x61, ldapInvalidCredentials, "",
					ldapSays("80090308: LdapErr: DSID-0C09041C, comment: AcceptSecurityContext error, data 52e", cv.persona())))
				return finish()
			case 0xa3: // SASL
				sasl, _ := children(auth.value)
				if len(sasl) == 0 {
					return finish()
				}
				f["mechanism"] = printable(sasl[0].value, 32)
				var token []byte
				if len(sasl) > 1 {
					token = sasl[1].value
				}
				reply, got, fp := ntlm.exchange(token)
				if got != nil {
					cred, tool = got, fp
					cred.Method = "sasl"
					cv.write(ldapResult(id, 0x61, ldapInvalidCredentials, "", ldapSays("8009030C: LdapErr: DSID-0C0906B5, comment: AcceptSecurityContext error, data 52e", cv.persona())))
					return finish()
				}
				if reply == nil {
					cv.write(ldapResult(id, 0x61, ldapInvalidCredentials, "", ""))
					return finish()
				}
				if cv.write(ldapResult(id, 0x61, ldapSaslInProgress, "", "", der(0x87, reply))) != nil {
					return finish()
				}
			case 0x89: // Sicily package discovery
				f["mechanism"] = "sicily"
				if cv.write(ldapResult(id, 0x61, ldapSuccess, "NTLM", "")) != nil {
					return finish()
				}
			case 0x8a: // Sicily negotiate: the CHALLENGE goes back in matchedDN
				f["mechanism"] = "sicily"
				if msg := ntlmMessage(auth.value, 1); msg != nil {
					if cv.write(ldapResult(id, 0x61, ldapSuccess, string(ntlm.negotiate(msg)), "")) != nil {
						return finish()
					}
					continue
				}
				return finish()
			case 0x8b: // Sicily response
				if msg := ntlmMessage(auth.value, 3); msg != nil {
					cred, tool = ntlm.authenticate(msg)
				}
				cv.write(ldapResult(id, 0x61, ldapInvalidCredentials, "", ""))
				return finish()
			default:
				return finish()
			}
		case 0x63: // SearchRequest
			ops = append(ops, "search")
			fields, _ := children(op.value)
			base := ""
			if len(fields) > 0 {
				base = string(fields[0].value)
			}
			if f["base"] == "" {
				f["base"] = printable([]byte(base), 120)
			}
			if base == "" {
				if cv.write(rootDSE(id, domain, host)) != nil {
					return finish()
				}
				continue
			}
			if cv.write(ldapResult(id, 0x65, ldapOperationsError, "", ldapSays(ldapNeedsBind, cv.persona()))) != nil {
				return finish()
			}
		case 0x42: // UnbindRequest
			ops = append(ops, "unbind")
			return finish()
		default:
			ops = append(ops, fmt.Sprintf("op%02x", op.tag))
			return finish()
		}
	}
}
