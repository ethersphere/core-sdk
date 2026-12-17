package accesscontrol

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/ethersphere/bee/v2/pkg/accesscontrol/kvs"
	"github.com/ethersphere/bee/v2/pkg/crypto"
	"github.com/ethersphere/bee/v2/pkg/encryption"
	"github.com/ethersphere/bee/v2/pkg/file"
	"github.com/ethersphere/bee/v2/pkg/file/loadsave"
	"github.com/ethersphere/bee/v2/pkg/file/pipeline"
	"github.com/ethersphere/bee/v2/pkg/file/pipeline/builder"
	"github.com/ethersphere/bee/v2/pkg/file/redundancy"
	"github.com/ethersphere/bee/v2/pkg/storage"
	mockstorer "github.com/ethersphere/bee/v2/pkg/storer/mock"
	"github.com/ethersphere/bee/v2/pkg/swarm"
)

type recordingPutter struct {
	storage.Putter
	mu     sync.Mutex
	chunks map[string]string
}

func (r *recordingPutter) Put(ctx context.Context, ch swarm.Chunk) error {
	r.mu.Lock()
	r.chunks[ch.Address().String()] = hex.EncodeToString(ch.Data())
	r.mu.Unlock()
	return r.Putter.Put(ctx, ch)
}

type vectorStore struct {
	putter *recordingPutter
	ls     file.LoadSaver
	gls    file.LoadSaver
}

func newVectorStore() *vectorStore {
	st := mockstorer.New()
	putter := &recordingPutter{Putter: st.Cache(), chunks: map[string]string{}}
	pipe := func(encrypt bool) func() pipeline.Interface {
		return func() pipeline.Interface {
			return builder.NewPipelineBuilder(context.Background(), putter, encrypt, redundancy.NONE)
		}
	}
	return &vectorStore{
		putter: putter,
		ls:     loadsave.New(st.ChunkStore(), st.Cache(), pipe(false), redundancy.NONE),
		gls:    loadsave.New(st.ChunkStore(), st.Cache(), pipe(true), redundancy.NONE),
	}
}

func keyFromSeed(seed string) *ecdsa.PrivateKey {
	d, err := crypto.LegacyKeccak256([]byte(seed))
	if err != nil {
		panic(err)
	}
	key, _ := btcec.PrivKeyFromBytes(d)
	return key.ToECDSA()
}

func privHex(k *ecdsa.PrivateKey) string {
	return hex.EncodeToString(k.D.FillBytes(make([]byte, 32)))
}

func pubHex(k *ecdsa.PublicKey) string {
	return hex.EncodeToString(append(k.X.FillBytes(make([]byte, 32)), k.Y.FillBytes(make([]byte, 32))...))
}

func sharedX(priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey) []byte {
	x, _ := btcec.S256().ScalarMult(pub.X, pub.Y, priv.D.Bytes())
	return x.Bytes()
}

func mustHash(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	h, err := crypto.LegacyKeccak256(b)
	if err != nil {
		panic(err)
	}
	return h
}

func mustEncrypt(key, data []byte) []byte {
	out, err := encryption.New(key, 0, 0, hashFunc).Encrypt(data)
	if err != nil {
		panic(err)
	}
	return out
}

func fixedBytes(seed string, n int) []byte {
	return mustHash([]byte(seed))[:n]
}

func fixedRef(seed string, n int) []byte {
	return append(mustHash([]byte(seed+"/0")), mustHash([]byte(seed+"/1"))...)[:n]
}

func h(b []byte) string { return hex.EncodeToString(b) }

func TestGenerateActVectors(t *testing.T) {
	out := os.Getenv("ACT_VECTORS_OUT")
	if out == "" {
		t.Skip("ACT_VECTORS_OUT not set")
	}
	ctx := context.Background()

	publisher := keyFromSeed("core-sdk act publisher")
	alice := keyFromSeed("core-sdk act alice")
	bob := keyFromSeed("core-sdk act bob")
	carol := keyFromSeed("core-sdk act carol")
	var shortX *ecdsa.PrivateKey
	for i := 0; shortX == nil; i++ {
		k := keyFromSeed("core-sdk act short x " + strconv.Itoa(i))
		if len(sharedX(publisher, &k.PublicKey)) < 32 {
			shortX = k
		}
	}

	actNonce := uint64(1765280000123456789)
	glNonce := fixedBytes("core-sdk act grantee list nonce", 16)

	sessions := []map[string]any{}
	for _, g := range []*ecdsa.PrivateKey{alice, bob, shortX} {
		x := sharedX(publisher, &g.PublicKey)
		keys, err := NewDefaultSession(g).Key(&publisher.PublicKey, [][]byte{{0}, append([]byte{1}, actNonceBytes(actNonce)...), {1}, append([]byte{2}, glNonce...)})
		if err != nil {
			t.Fatal(err)
		}
		sessions = append(sessions, map[string]any{
			"privateKey":     privHex(g),
			"publicKey":      pubHex(&g.PublicKey),
			"sharedX":        h(x),
			"lookupKey":      h(keys[0]),
			"wrapKey":        h(keys[1]),
			"legacyWrapKey":  h(keys[2]),
			"granteeListKey": h(keys[3]),
		})
	}

	accessKey := fixedBytes("core-sdk act access key", 32)
	refNonce := fixedBytes("core-sdk act reference nonce", 16)
	plain64 := fixedRef("core-sdk act plain reference", 64)
	plain32 := fixedRef("core-sdk act plain reference", 32)
	contentKey, err := refKey(accessKey, refNonce)
	if err != nil {
		t.Fatal(err)
	}
	aliceKeys, _ := NewDefaultSession(publisher).Key(&alice.PublicKey, [][]byte{append([]byte{1}, actNonceBytes(actNonce)...), {1}})

	references := map[string]any{
		"accessKey":         h(accessKey),
		"nonce":             h(refNonce),
		"plain64":           h(plain64),
		"plain32":           h(plain32),
		"contentKey":        h(contentKey),
		"sealed":            sealRef(mustEncrypt(contentKey, plain64), refNonce).String(),
		"legacy64":          h(mustEncrypt(accessKey, plain64)),
		"legacy32":          h(mustEncrypt(accessKey, plain32)),
		"granteeListSealed": sealRef(mustEncrypt(mustHash(sharedX(publisher, &publisher.PublicKey), []byte{2}, glNonce), plain64), glNonce).String(),
		"granteeListLegacy": h(mustEncrypt(mustHash(sharedX(publisher, &publisher.PublicKey), []byte{1}), plain64)),
		"aliceAccessKeyRow": h(mustEncrypt(aliceKeys[0], accessKey)),
		"aliceLegacyKeyRow": h(mustEncrypt(aliceKeys[1], accessKey)),
	}

	store := newVectorStore()
	al := NewLogic(NewDefaultSession(publisher))
	act, err := kvs.New(store.ls)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []*ecdsa.PublicKey{&publisher.PublicKey, &alice.PublicKey, &bob.PublicKey} {
		if err := al.addEntry(ctx, act, g, accessKey, actNonceBytes(actNonce)); err != nil {
			t.Fatal(err)
		}
	}
	actRef, err := act.Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	actData, err := store.ls.Load(ctx, actRef.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	history, err := NewHistory(store.ls)
	if err != nil {
		t.Fatal(err)
	}
	historyEntries := []map[string]any{
		{"timestamp": int64(1765280000), "reference": h(fixedRef("history act 1", 32)), "metadata": map[string]string{"actnonce": "1765280000000000001", "encryptedglref": references["granteeListSealed"].(string)}},
		{"timestamp": int64(1765280100), "reference": h(fixedRef("history act 2", 32)), "metadata": map[string]string{"actnonce": "1765280100000000001"}},
		{"timestamp": int64(1765280200), "reference": h(fixedRef("history act 3", 32)), "metadata": map[string]string{}},
	}
	for _, e := range historyEntries {
		ts := e["timestamp"].(int64)
		ref, _ := hex.DecodeString(e["reference"].(string))
		mtdt := e["metadata"].(map[string]string)
		if err := history.Add(ctx, swarm.NewAddress(ref), &ts, &mtdt); err != nil {
			t.Fatal(err)
		}
	}
	historyRef, err := history.Store(ctx)
	if err != nil {
		t.Fatal(err)
	}

	granteeListData, err := serialize([]*ecdsa.PublicKey{&alice.PublicKey, &bob.PublicKey, &shortX.PublicKey})
	if err != nil {
		t.Fatal(err)
	}

	scenario := runScenario(t, publisher, alice, bob, carol)

	vectors := map[string]any{
		"publisher":        map[string]any{"privateKey": privHex(publisher), "publicKey": pubHex(&publisher.PublicKey), "selfSharedX": h(sharedX(publisher, &publisher.PublicKey))},
		"actNonce":         strconv.FormatUint(actNonce, 10),
		"actNonceBytes":    h(actNonceBytes(actNonce)),
		"granteeListNonce": h(glNonce),
		"sessions":         sessions,
		"references":       references,
		"actTable": map[string]any{
			"granteePublicKeys": []string{pubHex(&publisher.PublicKey), pubHex(&alice.PublicKey), pubHex(&bob.PublicKey)},
			"data":              string(actData),
			"address":           actRef.String(),
		},
		"history": map[string]any{"entries": historyEntries, "address": historyRef.String()},
		"granteeList": map[string]any{
			"publicKeys": []string{pubHex(&alice.PublicKey), pubHex(&bob.PublicKey), pubHex(&shortX.PublicKey)},
			"data":       h(granteeListData),
		},
		"scenario": scenario,
	}
	b, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runScenario(t *testing.T, publisher, alice, bob, carol *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	ctx := context.Background()
	store := newVectorStore()
	clock := time.Unix(1765280000, 0)
	now := func() time.Time { return clock }
	c := NewController(NewLogic(NewDefaultSession(publisher)))
	c.now = now
	steps := []map[string]any{}

	gl1, egl1, h1, _, err := c.UpdateHandler(ctx, store.ls, store.gls, swarm.ZeroAddress, swarm.ZeroAddress, &publisher.PublicKey, []*ecdsa.PublicKey{&alice.PublicKey, &bob.PublicKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	steps = append(steps, map[string]any{"op": "grant", "add": []string{pubHex(&alice.PublicKey), pubHex(&bob.PublicKey)}, "timestamp": clock.Unix(), "granteeListPlain": gl1.String(), "granteeList": egl1.String(), "history": h1.String()})

	clock = clock.Add(100 * time.Second)
	content1 := fixedRef("scenario content 1", 64)
	_, _, enc1, err := c.UploadHandler(ctx, store.ls, swarm.NewAddress(content1), &publisher.PublicKey, h1)
	if err != nil {
		t.Fatal(err)
	}
	steps = append(steps, map[string]any{"op": "upload", "timestamp": clock.Unix(), "history": h1.String(), "plain": h(content1), "reference": enc1.String()})

	clock = clock.Add(100 * time.Second)
	gl2, egl2, h2, _, err := c.UpdateHandler(ctx, store.ls, store.gls, egl1, h1, &publisher.PublicKey, nil, []*ecdsa.PublicKey{&bob.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	steps = append(steps, map[string]any{"op": "revoke", "revoke": []string{pubHex(&bob.PublicKey)}, "timestamp": clock.Unix(), "granteeListPlain": gl2.String(), "granteeList": egl2.String(), "history": h2.String()})

	clock = clock.Add(100 * time.Second)
	content2 := fixedRef("scenario content 2", 64)
	_, _, enc2, err := c.UploadHandler(ctx, store.ls, swarm.NewAddress(content2), &publisher.PublicKey, h2)
	if err != nil {
		t.Fatal(err)
	}
	steps = append(steps, map[string]any{"op": "upload", "timestamp": clock.Unix(), "history": h2.String(), "plain": h(content2), "reference": enc2.String()})

	legacy := legacyScenario(t, store, publisher, alice, carol)

	return map[string]any{
		"alice":  privHex(alice),
		"bob":    privHex(bob),
		"carol":  privHex(carol),
		"steps":  steps,
		"legacy": legacy,
		"chunks": store.putter.chunks,
	}
}

func legacyScenario(t *testing.T, store *vectorStore, publisher, alice, carol *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	ctx := context.Background()
	al := NewLogic(NewDefaultSession(publisher))
	act, err := kvs.New(store.ls)
	if err != nil {
		t.Fatal(err)
	}
	if err := al.AddPublisher(ctx, act, &publisher.PublicKey, nil); err != nil {
		t.Fatal(err)
	}
	if err := al.AddGrantee(ctx, act, &publisher.PublicKey, &alice.PublicKey, nil); err != nil {
		t.Fatal(err)
	}
	actRef, err := act.Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accessKey, err := al.getAccessKey(ctx, act, &publisher.PublicKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	history, err := NewHistory(store.ls)
	if err != nil {
		t.Fatal(err)
	}
	gl := NewGranteeList(store.gls)
	if err := gl.Add([]*ecdsa.PublicKey{&alice.PublicKey}); err != nil {
		t.Fatal(err)
	}
	glRef, err := gl.Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacyGlKey := mustHash(sharedX(publisher, &publisher.PublicKey), []byte{1})
	egl := mustEncrypt(legacyGlKey, glRef.Bytes())
	ts := int64(1765270000)
	mtdt := map[string]string{"encryptedglref": h(egl)}
	if err := history.Add(ctx, actRef, &ts, &mtdt); err != nil {
		t.Fatal(err)
	}
	historyRef, err := history.Store(ctx)
	if err != nil {
		t.Fatal(err)
	}
	content := fixedRef("legacy content", 64)
	content32 := fixedRef("legacy content", 32)

	clock := time.Unix(1765275000, 0)
	c := NewController(NewLogic(NewDefaultSession(publisher)))
	c.now = func() time.Time { return clock }
	_, egl2, h2, _, err := c.UpdateHandler(ctx, store.ls, store.gls, swarm.NewAddress(egl), historyRef, &publisher.PublicKey, []*ecdsa.PublicKey{&carol.PublicKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, entryAfter, err := lookupEntry(ctx, store.ls, h2)
	if err != nil {
		t.Fatal(err)
	}

	return map[string]any{
		"timestamp":           ts,
		"history":             historyRef.String(),
		"granteeList":         h(egl),
		"plain64":             h(content),
		"plain32":             h(content32),
		"reference64":         h(mustEncrypt(accessKey, content)),
		"reference32":         h(mustEncrypt(accessKey, content32)),
		"migratedAt":          clock.Unix(),
		"migratedHistory":     h2.String(),
		"migratedGranteeList": egl2.String(),
		"migratedActNonce":    entryAfter,
	}
}

func lookupEntry(ctx context.Context, ls file.LoadSaver, historyRef swarm.Address) (swarm.Address, string, error) {
	history, err := NewHistoryReference(ls, historyRef)
	if err != nil {
		return swarm.ZeroAddress, "", err
	}
	entry, err := history.Lookup(ctx, LatestTimestamp)
	if err != nil {
		return swarm.ZeroAddress, "", err
	}
	return entry.Reference(), entry.Metadata()[actNonceKey], nil
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestClientActVectors(t *testing.T) {
	in := os.Getenv("ACT_CLIENT_VECTORS")
	if in == "" {
		t.Skip("ACT_CLIENT_VECTORS not set")
	}
	raw, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Publisher, Alice, Bob, Carol                                 string
		UploadedAt                                                   int64
		History, GranteeList, Reference1, Plain1, Reference2, Plain2 string
		Chunks                                                       map[string]string
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	store := newVectorStore()
	for addr, data := range v.Chunks {
		if err := store.putter.Put(ctx, swarm.NewChunk(swarm.NewAddress(decodeHex(t, addr)), decodeHex(t, data))); err != nil {
			t.Fatal(err)
		}
	}
	priv := func(s string) *ecdsa.PrivateKey {
		key, _ := btcec.PrivKeyFromBytes(decodeHex(t, s))
		return key.ToECDSA()
	}
	publisher, alice, bob, carol := priv(v.Publisher), priv(v.Alice), priv(v.Bob), priv(v.Carol)
	history := swarm.NewAddress(decodeHex(t, v.History))
	download := func(reader *ecdsa.PrivateKey, ref string, ts int64) (string, error) {
		c := NewController(NewLogic(NewDefaultSession(reader)))
		got, err := c.DownloadHandler(ctx, store.ls, swarm.NewAddress(decodeHex(t, ref)), &publisher.PublicKey, history, ts)
		return got.String(), err
	}

	for _, reader := range []*ecdsa.PrivateKey{publisher, alice, bob} {
		if got, err := download(reader, v.Reference1, v.UploadedAt); err != nil || got != v.Plain1 {
			t.Fatalf("reference 1: got %s, %v", got, err)
		}
	}
	for _, reader := range []*ecdsa.PrivateKey{publisher, alice} {
		if got, err := download(reader, v.Reference2, LatestTimestamp); err != nil || got != v.Plain2 {
			t.Fatalf("reference 2: got %s, %v", got, err)
		}
	}
	if _, err := download(bob, v.Reference2, LatestTimestamp); err == nil {
		t.Fatal("revoked grantee read the latest ACT")
	}

	c := NewController(NewLogic(NewDefaultSession(publisher)))
	grantees, err := c.Get(ctx, store.ls, &publisher.PublicKey, swarm.NewAddress(decodeHex(t, v.GranteeList)))
	if err != nil || len(grantees) != 1 || !grantees[0].Equal(&alice.PublicKey) {
		t.Fatalf("grantees: %v, %v", grantees, err)
	}

	_, _, newHistory, _, err := c.UpdateHandler(ctx, store.ls, store.gls, swarm.NewAddress(decodeHex(t, v.GranteeList)), history, &publisher.PublicKey, []*ecdsa.PublicKey{&carol.PublicKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, encrypted, err := c.UploadHandler(ctx, store.ls, swarm.NewAddress(decodeHex(t, v.Plain1)), &publisher.PublicKey, newHistory)
	if err != nil {
		t.Fatal(err)
	}
	for _, reader := range []*ecdsa.PrivateKey{alice, carol} {
		got, err := NewController(NewLogic(NewDefaultSession(reader))).DownloadHandler(ctx, store.ls, encrypted, &publisher.PublicKey, newHistory, LatestTimestamp)
		if err != nil || got.String() != v.Plain1 {
			t.Fatalf("after Bee grant: got %s, %v", got, err)
		}
	}
}
