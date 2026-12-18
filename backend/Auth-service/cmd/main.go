package main

import (
	"log"
	"log/slog"
	"net"

	v1 "github.com/Treeesk/MilesAndUs/backend/Auth-service/gen/auth/v1"
	"github.com/Treeesk/MilesAndUs/backend/Auth-service/internal/config"
	"github.com/Treeesk/MilesAndUs/backend/Auth-service/internal/handler"
	"github.com/Treeesk/MilesAndUs/backend/Auth-service/internal/service"
	"github.com/joho/godotenv"
	"google.golang.org/grpc"
)

func main() {
	err := godotenv.Load()
	if err != nil {
		log.Println("config: error loading .env file, use base vars")
	}
	cfg := config.Load()

	lis, err := net.Listen("tcp", cfg.BaseURL)
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}
	// создание структуры grpc сервиса
	// через конструктор и присваение в интерфейс
	authService := service.NewService(BotToken)
	handl := handler.NewHandler(authService)

	grpcServer := grpc.NewServer()
	v1.RegisterAuthServiceServer(grpcServer, handl)
	err = grpcServer.Serve(lis)
	if err != nil {
		log.Fatalf("failed to serve: %v", err)
	}
	slog.Info("Server started")
}
