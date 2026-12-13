package proxybridge

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	minEthFrameLen      = 14
	maxEthFrameLen      = 65_536
	frameLenPrefixSize  = 4
	maxPooledFrameCap   = 8192
	defaultPooledBufCap = 2048
)

var (
	errInvalidFrameLen = errors.New("invalid ethernet frame length")
	errFrameTooLarge   = errors.New("outgoing frame exceeds maximum length")
)

type framePool struct {
	pool sync.Pool
}

func newFramePool() *framePool {
	return &framePool{
		pool: sync.Pool{
			New: func() any {
				b := make([]byte, 0, defaultPooledBufCap)
				return &b
			},
		},
	}
}

func (p *framePool) get(minLen int) *[]byte {
	bp := p.pool.Get().(*[]byte)
	if cap(*bp) < minLen {
		b := make([]byte, minLen)
		*bp = b
		return bp
	}
	*bp = (*bp)[:minLen]
	return bp
}

func (p *framePool) put(bp *[]byte) {
	if bp == nil || cap(*bp) > maxPooledFrameCap {
		return
	}
	*bp = (*bp)[:0]
	p.pool.Put(bp)
}

func readFrameInto(r io.Reader, pool *framePool) (*[]byte, int, error) {
	var hdr [frameLenPrefixSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, 0, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n < minEthFrameLen || n > maxEthFrameLen {
		return nil, 0, fmt.Errorf("%w: %d", errInvalidFrameLen, n)
	}
	bp := pool.get(n)
	if _, err := io.ReadFull(r, (*bp)[:n]); err != nil {
		pool.put(bp)
		return nil, 0, err
	}
	return bp, n, nil
}

func writeFrame(w io.Writer, frame []byte, pool *framePool) error {
	if len(frame) < minEthFrameLen || len(frame) > maxEthFrameLen {
		return fmt.Errorf("%w: %d", errFrameTooLarge, len(frame))
	}
	total := frameLenPrefixSize + len(frame)
	bp := pool.get(total)
	defer pool.put(bp)
	buf := (*bp)[:total]
	binary.BigEndian.PutUint32(buf[:frameLenPrefixSize], uint32(len(frame)))
	copy(buf[frameLenPrefixSize:], frame)
	return writeFull(w, buf)
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
