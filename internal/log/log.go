package log

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"
)

type Level int

const (
	LevelInfo Level = iota
	LevelWarn
	LevelError
)

var (
	infoLogger  *log.Logger
	warnLogger  *log.Logger
	errorLogger *log.Logger
	minLevel    Level
)

func Init(level string, filePath string) error {
	switch strings.ToLower(level) {
	case "info":
		minLevel = LevelInfo
	case "warn":
		minLevel = LevelWarn
	case "error":
		minLevel = LevelError
	default:
		minLevel = LevelInfo
	}

	var w io.Writer = os.Stdout
	if filePath != "" {
		f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return fmt.Errorf("open log file: %w", err)
		}
		w = io.MultiWriter(os.Stdout, f)
	}

	flags := log.Ldate | log.Ltime | log.Lmicroseconds
	infoLogger = log.New(w, "[INFO]  ", flags)
	warnLogger = log.New(w, "[WARN]  ", flags)
	errorLogger = log.New(w, "[ERROR] ", flags)
	return nil
}

func Info(format string, v ...any) {
	if minLevel <= LevelInfo {
		infoLogger.Output(2, fmt.Sprintf(format, v...))
	}
}

func Warn(format string, v ...any) {
	if minLevel <= LevelWarn {
		warnLogger.Output(2, fmt.Sprintf(format, v...))
	}
}

func Error(format string, v ...any) {
	if minLevel <= LevelError {
		errorLogger.Output(2, fmt.Sprintf(format, v...))
	}
}

func init() {
	// default logger to stdout
	flags := log.Ldate | log.Ltime | log.Lmicroseconds
	infoLogger = log.New(os.Stdout, "[INFO]  ", flags)
	warnLogger = log.New(os.Stdout, "[WARN]  ", flags)
	errorLogger = log.New(os.Stdout, "[ERROR] ", flags)
}
