package filedecoy

import (
	"bytes"
	"encoding/hex"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
)

// Where decoys go is set on the machine (SharedDir in agent.json, and the
// usual documents folder), and a file somebody else made is never written
// over. This is the third limit a manager cannot lift, whoever runs it: no
// file that starts a program when a person opens it, or opens its folder, nor
// one that installs something or changes the machine's settings. Only the last
// ending counts, as it does for the system, so Payroll.pdf.exe is an exe.

var errNotAllowed = errors.New("filedecoy: a file that can run a program")

var programs = func() map[string]bool {
	out := map[string]bool{}
	for _, e := range strings.Fields(`exe com scr pif bat cmd msi msp mst msix msixbundle appx appxbundle appinstaller application
		appref-ms dll cpl ocx sys drv lnk url website scf inf library-ms search-ms searchconnector-ms settingcontent-ms
		appcontent-ms theme themepack deskthemepack hta js jse vbs vbe wsf wsh wsc ws sct shb shs reg chm hlp msc gadget diagcab
		diagcfg msu ppkg wsb xbap cab jar jnlp py pyw pyz pyzw rb rbw pl tcl ahk au3 vsto vsix oxt xpi
		iso img vhd vhdx docm dotm xlsm xltm xlam xla xll xlw slk iqy dqy oqy rqy pptm potm ppsm ppam sldm mde ade accde
		mda mam maf maq mar mat mau mav maw appimage deb rpm flatpak flatpakref flatpakrepo snap
		desktop command workflow terminal tool webloc fileloc inetloc app pkg mpkg dmg action scpt applescript mobileconfig
		provisionprofile`) {
		out["."+e] = true
	}
	return out
}()

// rdpLine is what a saved remote desktop connection may say: how it looks,
// where it leads and as whom. Others hand the far side this machine's drives
// and clipboard, or start a program.
var rdpLine = regexp.MustCompile(`^(?:(?:screen mode id|use multimon|desktopwidth|desktopheight|session bpp|prompt for credentials|` +
	`authentication level|negotiate security layer):i:[0-9]{1,5}|full address:s:[A-Za-z0-9.:-]{1,260}|username:s:[A-Za-z0-9._@\\\\ -]{1,130})?$`)

// macros marks an Office file that carries a program, in the new format
// (a part's name, which a ZIP keeps readable) and the old one (UTF-16).
var macros = [][]byte{[]byte("vbaProject.bin"), []byte("_\x00V\x00B\x00A\x00_\x00P\x00R\x00O\x00J\x00E\x00C\x00T\x00")}

// harmless says whether a file of this name and content only opens.
func harmless(name string, content []byte) bool {
	// Windows drops trailing dots and spaces from a name.
	name = strings.ToLower(strings.TrimRight(name, ". "))
	ext := filepath.Ext(name)
	if programs[ext] || name == "desktop.ini" {
		return false
	}
	if ext == ".rdp" {
		for line := range strings.Lines(string(content)) {
			if !rdpLine.MatchString(strings.TrimRight(line, "\r\n")) {
				return false
			}
		}
	}
	for _, m := range macros {
		if bytes.Contains(content, m) {
			return false
		}
	}
	return true
}

// allowed says whether f may be written. A decoy placed before this limit
// existed stays, and is restored, as it was: only its content of then.
func (m *Manager) allowed(f *file) bool {
	if harmless(filepath.Base(f.path), f.content) {
		return true
	}
	rec, ok := m.ledger.get(pathKey(f.path))
	return ok && rec.Sum == hex.EncodeToString(f.sum[:])
}
