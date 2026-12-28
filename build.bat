@echo off
setlocal
if not exist bin mkdir bin
echo [1/3] build windows amd64 ...
go build -trimpath -ldflags "-s -w" -o bin\linux_Sentinel_Sec.exe . || goto :err
echo [2/3] build linux amd64 ...
set GOOS=linux
set GOARCH=amd64
go build -trimpath -ldflags "-s -w" -o bin\linux_Sentinel_Sec_linux_amd64 . || goto :err
echo [3/3] build linux arm64 ...
set GOARCH=arm64
go build -trimpath -ldflags "-s -w" -o bin\linux_Sentinel_Sec_linux_arm64 . || goto :err
echo build ok: bin\
exit /b 0
:err
echo build failed
exit /b 1
