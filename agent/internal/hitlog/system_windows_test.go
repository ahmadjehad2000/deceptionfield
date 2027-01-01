package hitlog

import "testing"

func TestTheApplicationLogTakesALine(t *testing.T) {
	to, err := openSystem("deceptionfield-agent-test")
	if err != nil {
		t.Fatal(err)
	}
	defer to.Close()
	if _, err := to.Write([]byte(`{"schema":"deceptionfield.hit/1","kind":"start"}`)); err != nil {
		t.Fatal(err)
	}
}
