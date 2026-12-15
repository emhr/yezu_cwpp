package main

import (
	"context"
	"github.com/emhr/yezu_cwpp/core"
	"github.com/emhr/yezu_cwpp/wire"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"log"
	"net"
	"os"
	"time"
)

type document struct {
	ID     string `bson:"_id"`
	Seen   time.Time
	Groups []*wire.Group
}
type inventoryStore interface {
	save(context.Context, document) error
	read(context.Context, string) (document, error)
}

func (d db) save(ctx context.Context, v document) error {
	_, e := d.c.Database().Collection("inventory").ReplaceOne(ctx, bson.M{"_id": v.ID}, v, options.Replace().SetUpsert(true))
	return e
}
func (d db) read(ctx context.Context, id string) (document, error) {
	var v document
	e := d.c.Database().Collection("inventory").FindOne(ctx, bson.M{"_id": id}).Decode(&v)
	return v, e
}

type rpcServer struct {
	wire.UnimplementedAgentServer
	security securityStore
	hosts    store
	assets   inventoryStore
	token    string
}

func (s *rpcServer) auth(ctx context.Context, id string) error {
	a := metadata.ValueFromIncomingContext(ctx, "authorization")
	if len(a) != 1 || !same(a[0], "Bearer "+s.token) {
		return status.Error(codes.Unauthenticated, "invalid token")
	}
	if !validID.MatchString(id) {
		return status.Error(codes.InvalidArgument, "invalid id")
	}
	return nil
}
func percent(f float64) bool { return f >= 0 && f <= 100 }
func (s *rpcServer) Heartbeat(ctx context.Context, m *wire.Metrics) (*wire.Ack, error) {
	if e := s.auth(ctx, m.Id); e != nil {
		return nil, e
	}
	if m.Name == "" || !percent(m.Cpu) || !percent(m.Ram) || !percent(m.Disk) {
		return nil, status.Error(codes.InvalidArgument, "invalid metrics")
	}
	h := core.Host{ID: m.Id, Name: m.Name, OS: m.Os, Arch: m.Arch, IP: m.Ip, Mount: m.Mount, CPU: m.Cpu, RAM: m.Ram, Disk: m.Disk, Seen: time.Now().UTC()}
	if s.hosts.put(ctx, h) != nil {
		return nil, status.Error(codes.Unavailable, "write failed")
	}
	return &wire.Ack{}, nil
}
func (s *rpcServer) Inventory(ctx context.Context, v *wire.Snapshot) (*wire.Ack, error) {
	if e := s.auth(ctx, v.Id); e != nil {
		return nil, e
	}
	if len(v.Groups) > 16 {
		return nil, status.Error(codes.InvalidArgument, "too many groups")
	}
	if s.assets.save(ctx, document{v.Id, time.Now().UTC(), v.Groups}) != nil {
		return nil, status.Error(codes.Unavailable, "inventory write failed")
	}
	return &wire.Ack{}, nil
}
func serveRPC(d db, token string) {
	addr := os.Getenv("GRPC_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8788"
	}
	l, e := net.Listen("tcp", addr)
	if e != nil {
		log.Fatal(e)
	}
	server := grpc.NewServer()
	wire.RegisterAgentServer(server, &rpcServer{security: securityStore{center{d.c.Database().Collection("events")}, d.c.Database().Collection("baseline")}, hosts: d, assets: d, token: token})
	log.Fatal(server.Serve(l))
}
