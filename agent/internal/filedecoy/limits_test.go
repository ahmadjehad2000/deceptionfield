package filedecoy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestEveryFileTheManagerMakesIsHarmless(t *testing.T) {
	var made struct {
		Files []struct{ Name, Content string }
	}
	raw, err := os.ReadFile(filepath.Join("..", "crumbs", "testdata", "manager.json"))
	if err != nil || json.Unmarshal(raw, &made) != nil || len(made.Files) == 0 {
		t.Fatal("testdata/manager.json", err)
	}
	for _, f := range made.Files {
		if !harmless(f.Name, []byte(f.Content)) {
			t.Errorf("%s is refused", f.Name)
		}
	}
}

func TestAFileThatCanRunAProgramIsRefused(t *testing.T) {
	for name, content := range map[string]string{
		"Payroll.exe": "", "Payroll.pdf.LNK": "", "Payroll.bat.": "", "Payroll.scr . .": "", "desktop.ini": "", "Budget.xlsm": "",
		"jump.rdp":    "full address:s:files.example.com\r\ndrivestoredirect:s:*\r\n",
		"jump2.rdp":   "full address:s:files.example.com\nalternate shell:s:cmd.exe\n",
		"Budget.xlsx": "PK\x03\x04 xl/vbaProject.bin", "Budget.xls": "\xd0\xcf_\x00V\x00B\x00A\x00_\x00P\x00R\x00O\x00J\x00E\x00C\x00T\x00",
	} {
		if harmless(name, []byte(content)) {
			t.Errorf("%s is allowed", name)
		}
	}
	for _, name := range []string{"config.ini", "Payroll 2026.xlsx", "exe", "notes.exe.txt", "passwords.kdbx"} {
		if !harmless(name, nil) {
			t.Errorf("%s is refused", name)
		}
	}
}
