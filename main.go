package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go counter main.c -- -I/usr/include/x86_64-linux-gnu

import (
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {

	// Remove limite de memória do eBPF
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}


	// Carrega o programa eBPF gerado
	var objs counterObjects

	if err := loadCounterObjects(&objs, nil); err != nil {
		log.Fatal("carregando eBPF:", err)
	}

	defer objs.Close()


	// Escolha sua interface
	iface, err := net.InterfaceByName("wlp0s20f3")
	if err != nil {
		log.Fatal(err)
	}


	// Anexa XDP na interface
	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program: objs.CountPackets,
		Interface: iface.Index,
	})

	if err != nil {
		log.Fatal("attach XDP:", err)
	}

	defer xdpLink.Close()


	log.Println("XDP iniciado")


	// Para encerrar com Ctrl+C
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)


	ticker := time.NewTicker(time.Second)

	for {

		select {

		case <-ticker.C:

			var key uint32 = 0
			var value uint64


			err := objs.PacketCount.Lookup(key, &value)

			if err != nil {
				log.Println(err)
				continue
			}


			log.Printf("Pacotes recebidos: %d\n", value)



		case <-stop:
			log.Println("finalizando")
			return
		}
	}
}