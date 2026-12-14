package collector

import (
	"io"
	"os"
)

func sysvolOpenFile(path string) (io.ReadCloser, error) {
	return os.Open(path)
}
