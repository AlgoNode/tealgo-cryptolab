package main

import (
	"context"
	"errors"
	"fmt"
	"image"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
)

// Capture is opt-in. Accept only numbered local devices, never user-provided
// FFmpeg options, filenames or URLs. A frame lives in memory for one decode.
func deviceInput(platform string, index int) ([]string, error) {
	if index < 0 || index > 255 {
		return nil, errors.New("camera number must be 0 to 255")
	}
	n := strconv.Itoa(index)
	switch platform {
	case "linux":
		return []string{"-f", "v4l2", "-i", "/dev/video" + n}, nil
	case "darwin":
		return []string{"-f", "avfoundation", "-framerate", "30", "-i", n + ":none"}, nil
	default:
		return nil, errors.New("live camera requires Linux or macOS, use file import instead")
	}
}

type capture struct {
	results chan string
	done    chan error
	cancel  context.CancelFunc
}

func openCamera(index int) (*capture, error) {
	args, err := deviceInput(runtime.GOOS, index)
	if err != nil {
		return nil, err
	}
	return captureVideo(args)
}

// The test harness substitutes a local synthetic video for the device.
func captureVideo(input []string) (*capture, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	args := []string{"-nostdin", "-hide_banner", "-loglevel", "error", "-filter_threads", "1", "-threads", "1"}
	args = append(args, input...)
	args = append(args, "-an", "-vf", "fps=6,scale=1280:720:force_original_aspect_ratio=decrease,pad=1280:720:(ow-iw)/2:(oh-ih)/2", "-pix_fmt", "gray", "-threads", "1", "-f", "rawvideo", "pipe:1")
	cmd := exec.CommandContext(ctx, "ffmpeg", args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		cancel()
		pipe.Close()
		return nil, fmt.Errorf("cannot start FFmpeg: %w", err)
	}
	c := &capture{make(chan string), make(chan error, 1), cancel}
	go func() {
		defer cancel()
		frame := image.NewGray(image.Rect(0, 0, 1280, 720))
		for ctx.Err() == nil {
			if _, err := io.ReadFull(pipe, frame.Pix); err != nil {
				break
			}
			text, err := portable.DecodeQR(frame)
			if err != nil {
				continue
			}
			select {
			case c.results <- text:
			case <-ctx.Done():
			}
		}
		pipe.Close()
		err := cmd.Wait()
		switch {
		case ctx.Err() != nil:
			err = ctx.Err()
		case err != nil:
			err = errors.New("camera unavailable. Check device number, permissions and FFmpeg")
		default:
			err = io.EOF
		}
		c.done <- err
		close(c.done)
	}()
	return c, nil
}

func (c *capture) stop() {
	c.cancel()
	<-c.done
}

// A coordinator can collect a phone's first public key before a wallet
// policy exists. The caller validates the completed file before saving it.
func (c cli) scanCamera(kind string, index int) ([]byte, error) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	camera, err := openCamera(index)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(c.errOut, "Scanning %s on camera %d. Ctrl+C cancels.\n", kind, index)
	return camera.collect(ctx, kind, c.errOut)
}

func (c *capture) collect(ctx context.Context, kind string, progress io.Writer) ([]byte, error) {
	defer c.stop()
	set := portable.FrameSet{Kind: kind}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case err := <-c.done:
			return nil, err
		case line := <-c.results:
			before := set.Count
			if err := set.Add(line); err != nil {
				return nil, err
			}
			if set.Count != before {
				fmt.Fprintf(progress, "Received %d of %d frames\n", set.Count, len(set.Parts))
			}
			if set.Count == len(set.Parts) {
				return set.Payload()
			}
		}
	}
}
