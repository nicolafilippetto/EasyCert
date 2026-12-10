// dnsproxy is a test-only DNS server that emulates the public DNS for the end-to-end test:
// names in the acme-dns zone are answered by acme-dns, everything else by pebble-challtestsrv,
// and CNAMEs from challtestsrv into the acme-dns zone are followed, so Pebble sees the same
// "_acme-challenge CNAME -> acme-dns TXT" chain a real CA would see.
package main

import (
	"flag"
	"log"
	"strings"

	"github.com/miekg/dns"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18052", "address to listen on")
	zone := flag.String("zone", "auth.e2e.test.", "zone served by acme-dns")
	acmeDNS := flag.String("acme-dns", "127.0.0.1:18054", "acme-dns DNS address")
	fallback := flag.String("fallback", "127.0.0.1:18053", "challtestsrv DNS address")
	flag.Parse()
	z := dns.Fqdn(strings.ToLower(*zone))

	upstream := func(name string) string {
		if dns.IsSubDomain(z, strings.ToLower(name)) {
			return *acmeDNS
		}
		return *fallback
	}

	dns.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		c := new(dns.Client)
		q := r.Question[0]
		resp, _, err := c.Exchange(r, upstream(q.Name))
		if err != nil {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
			return
		}
		// Follow a CNAME that leaves the fallback server's data.
		for i := 0; i < 5; i++ {
			var target string
			hasFinal := false
			for _, rr := range resp.Answer {
				if cn, ok := rr.(*dns.CNAME); ok {
					target = cn.Target
				} else if rr.Header().Rrtype == q.Qtype {
					hasFinal = true
				}
			}
			if target == "" || hasFinal || q.Qtype == dns.TypeCNAME {
				break
			}
			m := new(dns.Msg)
			m.SetQuestion(target, q.Qtype)
			next, _, err := c.Exchange(m, upstream(target))
			if err != nil {
				break
			}
			resp.Answer = append(resp.Answer, next.Answer...)
			if len(next.Answer) == 0 {
				break
			}
		}
		resp.Id = r.Id
		_ = w.WriteMsg(resp)
	})

	for _, proto := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: *listen, Net: proto}
		go func(s *dns.Server) { log.Fatal(s.ListenAndServe()) }(srv)
	}
	log.Printf("dnsproxy listening on %s (zone %s -> %s, rest -> %s)", *listen, z, *acmeDNS, *fallback)
	select {}
}
