package main

import (
	"log"
	"net"

	v1 "github.com/Treeesk/MilesAndUs/backend/Auth-service/gen/auth/v1"
	"github.com/joho/godotenv"
	"google.golang.org/grpc"
)

func main() {
	err := godotenv.Load()
	if err != nil {
		log.Println("config: error loading .env file, use base vars")
	}
	lis, err := net.Listen("tcp", "localhost:8080")
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}

	grpcServer := grpc.NewServer() // мб opts заполнить
	v1.RegisterAuthServiceServer(grpcServer)
	grpcServer.Serve(lis)
}
