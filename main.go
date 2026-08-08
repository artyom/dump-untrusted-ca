package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"flag"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"
)

func main() {
	log.SetFlags(0)
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := run(ctx, flag.Arg(0)); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, dst string) error {
	if dst == "" {
		return errors.New("want an https url as a first argument")
	}
	u, err := url.Parse(dst)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return errors.New("want an https url")
	}
	hostname := u.Hostname()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, dst, nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	for i, cert := range resp.TLS.PeerCertificates {
		if !cert.IsCA {
			continue
		}
		log.Printf("Certificate %d: Subject: %s Issuer: %s", i, cert.Subject, cert.Issuer)
		if err := pem.Encode(&buf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		}); err != nil {
			return err
		}
	}
	if buf.Len() == 0 {
		return errors.New("no certificate authority certificates found")
	}
	name := hostname + ".pem"
	log.Printf("saving certificate chain to %s", name)
	return os.WriteFile(name, buf.Bytes(), 0o666)
}
