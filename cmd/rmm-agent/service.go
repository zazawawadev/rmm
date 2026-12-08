package main

// OS service integration (D3). One binary, several modes:
//
//	rmm-agent -service install   --token <t> --server <url>   (one-click install)
//	rmm-agent -service uninstall
//	rmm-agent -service start|stop
//	rmm-agent -service run       (used by the OS supervisor itself)
//
// Installing as a service is what makes the agent survive reboot before login,
// which is the actual meaning of "installed". No Run-key, no login item: those
// are the exact indicators EDR associates with rogue RMM.

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/kardianos/service"
)

const svcName = "rmm-agent"
const svcDisplay = "RMM Agent"

// svcProgram adapts run() to kardianos/service's Program interface.
type svcProgram struct {
	cfg    cfg
	stopCh chan struct{}
	done   chan struct{}
}

func (p *svcProgram) Start(_ service.Service) error {
	p.stopCh = make(chan struct{})
	p.done = make(chan struct{})
	go func() {
		defer close(p.done)
		if err := run(p.cfg, p.stopCh); err != nil {
			log.Printf("agent: %v", err)
		}
	}()
	return nil
}

func (p *svcProgram) Stop(_ service.Service) error {
	if p.stopCh != nil {
		close(p.stopCh)
		select {
		case <-p.done:
		case <-time.After(15 * time.Second):
			log.Printf("agent: shutdown timed out, forcing")
		}
	}
	return nil
}

func newService(c cfg) (service.Service, *svcProgram, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	// Preserve the config the operator passed at install time so the service
	// starts identically on boot. The token is NOT persisted here: it was
	// consumed during enrollment and lives in agent.json only.
	args := []string{"-service", "run", "-server", c.server, "-state", c.statePath}
	svcCfg := &service.Config{
		Name:        svcName,
		DisplayName: svcDisplay,
		Description: "Endpoint management agent",
		Executable:  exe,
		Arguments:   args,
		// systemd hardening for the Linux unit.
		Option: service.KeyValue{
			"Restart":     "on-failure",
			"RestartSec":  "10",
			"LimitNOFILE": "65536",
			"After":       "network-online.target",
			"WantedBy":    "multi-user.target",
			"RunAtLoad":   true,  // launchd
			"KeepAlive":   true,  // launchd
			"UserService": false, // system-wide
		},
	}
	prg := &svcProgram{cfg: c}
	svc, err := service.New(prg, svcCfg)
	if err != nil {
		return nil, nil, err
	}
	return svc, prg, nil
}

// runService executes the requested service control verb.
func runService(c cfg) {
	svc, prg, err := newService(c)
	if err != nil {
		log.Fatalf("service: %v", err)
	}
	switch c.svcCmd {
	case "install":
		// Enroll BEFORE installing so the service has valid credentials on the
		// very first boot. This is the "one click": install does enroll for you.
		if c.token != "" {
			if _, err := loadState(c.statePath); err != nil {
				log.Printf("enrolling before service install")
				if err := run(cfg{
					server: c.server, token: c.token, statePath: c.statePath,
					enrollOnly: true,
				}, nil); err != nil {
					log.Fatalf("pre-install enroll failed: %v", err)
				}
			}
		}
		if err := svc.Install(); err != nil {
			log.Fatalf("install: %v", err)
		}
		if err := svc.Start(); err != nil {
			log.Fatalf("start: %v", err)
		}
		fmt.Printf("installed and started %s\n", svcName)
	case "uninstall":
		_ = svc.Stop()
		if err := svc.Uninstall(); err != nil {
			log.Fatalf("uninstall: %v", err)
		}
		// Remove credentials so a reinstall cannot silently reuse them.
		_ = os.Remove(c.statePath)
		fmt.Printf("uninstalled %s\n", svcName)
	case "start":
		log.Printf("start: %v", svc.Start())
	case "stop":
		log.Printf("stop: %v", svc.Stop())
	case "run":
		// Supervisor path: kardianos handles signals and calls Start/Stop.
		if err := svc.Run(); err != nil {
			log.Printf("service run: %v", err)
		}
		_ = prg
	default:
		log.Fatalf("unknown -service verb %q", c.svcCmd)
	}
}
