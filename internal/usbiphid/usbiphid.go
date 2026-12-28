// Package usbiphid is a userspace USB/IP client for one HID interface.
//
// Note: this client was created by Claude Fable 5.2.
package usbiphid

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	usbipVersion = 0x0111
	opReqDevlist = 0x8005
	opReqImport  = 0x8003
	cmdSubmit    = 1
	retSubmit    = 3
	dirOut       = 0
	dirIn        = 1
)

const handshakeTimeout = 5 * time.Second

var ErrTimeout = errors.New("usbiphid: timeout")

type ret struct {
	status int32
	data   []byte
}

type waiter struct {
	in bool
	ch chan ret
}

type Device struct {
	conn  net.Conn
	devid uint32
	epIn  uint32
	epOut uint32
	inLen int

	wmu     sync.Mutex
	mu      sync.Mutex
	seq     uint32
	waiters map[uint32]*waiter
	readErr error
	done    chan struct{}

	pendingIn *waiter
}

func firstBusID(addr string) (string, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return "", err
	}
	req := make([]byte, 8)
	binary.BigEndian.PutUint16(req[0:], usbipVersion)
	binary.BigEndian.PutUint16(req[2:], opReqDevlist)
	if _, err := c.Write(req); err != nil {
		return "", err
	}
	hdr := make([]byte, 12)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return "", err
	}
	if n := binary.BigEndian.Uint32(hdr[8:]); n == 0 {
		return "", errors.New("usbiphid: no exported devices")
	}
	dev := make([]byte, 312)
	if _, err := io.ReadFull(c, dev); err != nil {
		return "", err
	}
	return cstr(dev[256:288]), nil
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// Open imports the first exported device at addr and claims its first HID interface.
func Open(addr string) (*Device, error) {
	busid, err := firstBusID(addr)
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if err := c.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		_ = c.Close()
		return nil, err
	}
	req := make([]byte, 40)
	binary.BigEndian.PutUint16(req[0:], usbipVersion)
	binary.BigEndian.PutUint16(req[2:], opReqImport)
	copy(req[8:], busid)
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(c, hdr); err != nil {
		_ = c.Close()
		return nil, err
	}
	if st := binary.BigEndian.Uint32(hdr[4:]); st != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("usbiphid: import of %q failed with status %d", busid, st)
	}
	info := make([]byte, 312)
	if _, err := io.ReadFull(c, info); err != nil {
		_ = c.Close()
		return nil, err
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		_ = c.Close()
		return nil, err
	}
	d := &Device{
		conn:    c,
		devid:   binary.BigEndian.Uint32(info[288:])<<16 | binary.BigEndian.Uint32(info[292:]),
		waiters: map[uint32]*waiter{},
		done:    make(chan struct{}),
	}
	go d.readLoop()

	if err := d.setup(); err != nil {
		_ = d.Close()
		return nil, err
	}
	return d, nil
}

func (d *Device) setup() error {
	head, err := d.control(true, []byte{0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 9, 0}, nil, 9)
	if err != nil {
		return fmt.Errorf("get config descriptor: %w", err)
	}
	if len(head) < 9 {
		return errors.New("usbiphid: short config descriptor")
	}
	total := binary.LittleEndian.Uint16(head[2:])
	setupPkt := []byte{0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 0, 0}
	binary.LittleEndian.PutUint16(setupPkt[6:], total)
	cfg, err := d.control(true, setupPkt, nil, int(total))
	if err != nil {
		return fmt.Errorf("get config descriptor: %w", err)
	}
	inHID := false
	for i := 0; i+2 <= len(cfg); {
		l, t := int(cfg[i]), cfg[i+1]
		if l < 2 || i+l > len(cfg) {
			break
		}
		switch t {
		case 4:
			inHID = cfg[i+5] == 3 && d.epIn == 0 && d.epOut == 0
		case 5:
			if inHID && cfg[i+3]&3 == 3 {
				addr := cfg[i+2]
				if addr&0x80 != 0 {
					d.epIn = uint32(addr & 0x0f)
					d.inLen = int(binary.LittleEndian.Uint16(cfg[i+4:]))
				} else {
					d.epOut = uint32(addr & 0x0f)
				}
			}
		}
		i += l
	}
	if d.epIn == 0 || d.epOut == 0 {
		return errors.New("usbiphid: no HID interface with interrupt endpoints")
	}
	if _, err := d.control(false, []byte{0x00, 0x09, cfg[5], 0x00, 0, 0, 0, 0}, nil, 0); err != nil {
		return fmt.Errorf("set configuration: %w", err)
	}
	return nil
}

func (d *Device) readLoop() {
	defer close(d.done)
	hdr := make([]byte, 48)
	for {
		if _, err := io.ReadFull(d.conn, hdr); err != nil {
			d.fail(err)
			return
		}
		cmd := binary.BigEndian.Uint32(hdr[0:])
		seq := binary.BigEndian.Uint32(hdr[4:])
		if cmd != retSubmit {
			continue
		}
		r := ret{status: int32(binary.BigEndian.Uint32(hdr[20:]))}
		n := binary.BigEndian.Uint32(hdr[24:])
		d.mu.Lock()
		w := d.waiters[seq]
		delete(d.waiters, seq)
		d.mu.Unlock()
		if w == nil {
			d.fail(fmt.Errorf("usbiphid: unexpected reply seq %d", seq))
			return
		}
		if w.in && n > 0 {
			r.data = make([]byte, n)
			if _, err := io.ReadFull(d.conn, r.data); err != nil {
				d.fail(err)
				return
			}
		}
		w.ch <- r
	}
}

func (d *Device) fail(err error) {
	d.mu.Lock()
	if d.readErr == nil {
		d.readErr = err
	}
	ws := d.waiters
	d.waiters = map[uint32]*waiter{}
	d.mu.Unlock()
	for _, w := range ws {
		close(w.ch)
	}
}

func (d *Device) submit(in bool, ep uint32, setup []byte, data []byte, length int) (*waiter, error) {
	w := &waiter{in: in, ch: make(chan ret, 1)}
	d.mu.Lock()
	if d.readErr != nil {
		d.mu.Unlock()
		return nil, d.readErr
	}
	d.seq++
	seq := d.seq
	d.waiters[seq] = w
	d.mu.Unlock()

	pkt := make([]byte, 48, 48+len(data))
	binary.BigEndian.PutUint32(pkt[0:], cmdSubmit)
	binary.BigEndian.PutUint32(pkt[4:], seq)
	binary.BigEndian.PutUint32(pkt[8:], d.devid)
	if in {
		binary.BigEndian.PutUint32(pkt[12:], dirIn)
	}
	binary.BigEndian.PutUint32(pkt[16:], ep)
	binary.BigEndian.PutUint32(pkt[24:], uint32(length))
	copy(pkt[40:], setup)
	if !in {
		pkt = append(pkt, data...)
	}
	d.wmu.Lock()
	_, err := d.conn.Write(pkt)
	d.wmu.Unlock()
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (d *Device) wait(w *waiter, timeout time.Duration) (ret, error) {
	var t <-chan time.Time
	if timeout >= 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		t = timer.C
	}
	select {
	case r, ok := <-w.ch:
		if !ok {
			return ret{}, d.readErr
		}
		return r, nil
	case <-t:
		return ret{}, ErrTimeout
	}
}

func (d *Device) control(in bool, setup, data []byte, length int) ([]byte, error) {
	if !in {
		length = len(data)
	}
	w, err := d.submit(in, 0, setup, data, length)
	if err != nil {
		return nil, err
	}
	r, err := d.wait(w, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if r.status != 0 {
		return nil, fmt.Errorf("usbiphid: control transfer status %d", r.status)
	}
	return r.data, nil
}

// Write sends one HID report.
func (d *Device) Write(report []byte) error {
	w, err := d.submit(false, d.epOut, nil, report, len(report))
	if err != nil {
		return err
	}
	r, err := d.wait(w, 5*time.Second)
	if err != nil {
		return err
	}
	if r.status != 0 {
		return fmt.Errorf("usbiphid: write status %d", r.status)
	}
	return nil
}

// Read receives one HID report. A negative timeout blocks.
func (d *Device) Read(timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		if d.pendingIn == nil {
			w, err := d.submit(true, d.epIn, nil, nil, d.inLen)
			if err != nil {
				return nil, err
			}
			d.pendingIn = w
		}
		left := time.Duration(-1)
		if timeout >= 0 {
			left = time.Until(deadline)
			if left < 0 {
				left = 0
			}
		}
		r, err := d.wait(d.pendingIn, left)
		if err != nil {
			if err != ErrTimeout {
				d.pendingIn = nil
			}
			return nil, err
		}
		d.pendingIn = nil
		if r.status != 0 {
			return nil, fmt.Errorf("usbiphid: read status %d", r.status)
		}
		if len(r.data) > 0 {
			return r.data, nil
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (d *Device) Close() error {
	err := d.conn.Close()
	<-d.done
	return err
}
