package client

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxFileSize = 10 << 20

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	if info.Size() > maxFileSize {
		return nil, errors.New("file exceeds 10 MiB")
	}
	// Файл может вырасти между проверкой размера и чтением.
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if len(data) > maxFileSize {
		return nil, errors.New("file exceeds 10 MiB")
	}
	return data, err
}

func (t *terminal) export(path string, data []byte) error {
	if len(data) > maxFileSize {
		return errors.New("file exceeds 10 MiB")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		if err := writeFile(f, data); err != nil {
			return errors.Join(err, os.Remove(path))
		}
		return nil
	}
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("refusing to replace a non-regular file")
	}
	ok, err := t.confirm(fmt.Sprintf("Replace %q?", path))
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("export canceled")
	}
	// Сначала полностью записываем новый файл, чтобы при ошибке сохранить старый.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gophkeeper-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := writeFile(tmp, data); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func writeFile(f *os.File, data []byte) error {
	_, err := f.Write(data)
	return errors.Join(err, f.Close())
}
