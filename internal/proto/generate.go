// Пакет pb содержит контракты gRPC и клиентский формат записей GophKeeper.
package pb

//go:generate protoc -I ../../api --go_out=../.. --go_opt=module=github.com/alexandrovas/gophkeeper --go-grpc_out=../.. --go-grpc_opt=module=github.com/alexandrovas/gophkeeper gophkeeper/v1/auth.proto gophkeeper/v1/vault.proto gophkeeper/v1/content.proto
