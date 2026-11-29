// Команда vault запускает локальный менеджер паролей: поднимает сервер на
// 127.0.0.1 и открывает интерфейс в браузере.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"vault/internal/server"
	"vault/internal/storage"
	"vault/internal/vault"
)

func main() {
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatalf("vault: %v", err)
	}
}

func run() error {
	defaultFile, err := storage.DefaultPath()
	if err != nil {
		return err
	}

	file := flag.String("file", defaultFile, "путь к файлу хранилища")
	port := flag.Int("port", 0, "порт (0 — любой свободный)")
	noBrowser := flag.Bool("no-browser", false, "не открывать браузер при запуске")
	flag.Parse()

	// Слушаем только петлевой интерфейс: из сети сервер недоступен.
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return fmt.Errorf("не удалось занять порт: %w", err)
	}
	actualPort := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)

	svc := vault.New(storage.New(*file))
	srv := server.New(svc, actualPort)

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	url := "http://127.0.0.1:" + actualPort
	fmt.Println("Хранилище:", *file)
	fmt.Println("Интерфейс:", url)
	if !svc.Exists() {
		fmt.Println("Хранилище ещё не создано, задайте мастер-пароль в браузере.")
	}
	fmt.Println("Чтобы выйти, нажмите Ctrl+C.")

	// Таймер закрывает хранилище по бездействию, даже если браузер закрыли
	// и запросов больше не приходит.
	stopSweep := make(chan struct{})
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				srv.Sweep()
			case <-stopSweep:
				return
			}
		}
	}()

	if !*noBrowser {
		openBrowser(url)
	}

	errc := make(chan error, 1)
	go func() { errc <- httpServer.Serve(listener) }()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errc:
		if err != http.ErrServerClosed {
			return err
		}
	case <-stop:
		fmt.Println("\nЗавершение работы.")
	}

	close(stopSweep)
	svc.Lock() // затираем ключ в памяти

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return httpServer.Shutdown(ctx)
}

// openBrowser пытается открыть интерфейс. Если не вышло, пользователь
// просто откроет адрес руками, поэтому ошибку показываем без паники.
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		fmt.Println("Не удалось открыть браузер, откройте адрес вручную.")
	}
}
