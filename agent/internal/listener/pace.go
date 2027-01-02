package listener

import "time"

// Time a decoy takes for what takes a real server time: a model that answers
// within milliseconds, or a download of gigabytes that is done at once, is
// none. paceOne is what a millisecond of it lasts; tests make it shorter.
var paceOne = time.Millisecond

const paceMost = 12 * time.Second // of one connection, waited in all

// pace is a wait of about ms milliseconds, a little different every time.
func (cv *conv) pace(ms int) time.Duration {
	d := cv.persona().stream("pace/" + time.Now().Format("05.000000"))
	return time.Duration(ms*3/4+d.n(ms/2+1)) * paceOne
}

// wait holds the answer back, as long as the connection has not waited enough.
func (cv *conv) wait(d time.Duration) {
	if d = min(d, paceMost-cv.waited); d <= 0 {
		return
	}
	cv.waited += d
	var quit <-chan struct{} = cv.hit.quit
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-quit:
	}
}
