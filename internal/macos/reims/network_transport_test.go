package reims

import "testing"

func TestRequireUnixNetworkTransports(t *testing.T) {
	for _, tc := range []struct {
		name, extra string
		valid       bool
	}{
		{"none", "-cpu host", true},
		{"unix", "-netdev stream,id=reimsbridge0,server=off,addr.type=unix,addr.path=bridge.sock -chardev socket,id=reimstools-out,path=out.sock -chardev socket,id=reimstools-in,path=in.sock", true},
		{"unix proxy", "-netdev stream,id=reimsproxy0,server=off,addr.type=unix,addr.path=proxy.sock -chardev socket,id=reimstools-out,path=out.sock -chardev socket,id=reimstools-in,path=in.sock", true},
		{"proxy TCP", "-netdev stream,id=reimsproxy0,server=off,addr.type=inet,addr.host=127.0.0.1,addr.port=12345", false},
		{"path contains field names", "-chardev 'socket,id=reimstools-out,path=host=abc-port=123.sock'", true},
		{"unrelated TCP", "-chardev socket,id=user-channel,host=127.0.0.1,port=12345", true},
		{"main TCP", "-netdev stream,id=reimsbridge0,server=off,addr.type=inet,addr.host=127.0.0.1,addr.port=12345", false},
		{"inline management TCP", "-chardev=socket,id=reimstools-in,host=127.0.0.1,port=12345", false},
		{"quoted management TCP", "-chardev 'socket,id=reimstools-out,host=::1,port=12345'", false},
		{"mixed management", "-chardev socket,id=reimstools-out,path=out.sock,port=", false},
		{"mixed main", "-netdev stream,id=reimsbridge0,server=off,addr.type=unix,addr.path=bridge.sock,addr.port=12345", false},
		{"duplicate path", "-netdev stream,id=reimsbridge0,server=off,addr.type=unix,addr.path=a,addr.path=b", false},
		{"duplicate id", "-chardev socket,id=reimstools-out,id=other,host=127.0.0.1,port=12345", false},
		{"missing value", "-chardev", false},
		{"bad quoting", "-chardev 'socket,id=reimstools-out", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := RequireUnixNetworkTransports(tc.extra)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, err=%v", tc.valid, err)
			}
		})
	}
}
