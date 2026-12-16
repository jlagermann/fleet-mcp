package vsphere

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/vapi/library"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
)

// Image is a Corelight sensor image (an OVF template) in a content library.
type Image struct {
	Name        string     `json:"name"`
	ID          string     `json:"id"`
	Library     string     `json:"library"`
	Version     string     `json:"version,omitempty"`
	SizeBytes   int64      `json:"size_bytes"`
	Created     *time.Time `json:"created,omitempty"`
	Description string     `json:"description,omitempty"`
}

// Library is a content library and the sensor images in it.
type Library struct {
	Name       string      `json:"name"`
	ID         string      `json:"id"`
	Type       string      `json:"type"`
	Datastores []Datastore `json:"datastores,omitempty"`
	Images     []Image     `json:"images"`
	// OtherItems counts items that are not Corelight sensor images
	// (ISOs, other templates).
	OtherItems int `json:"other_items"`
}

// Datastore is a datastore's name, ID and space.
type Datastore struct {
	Name       string `json:"name"`
	ID         string `json:"id"`
	FreeGB     int64  `json:"free_gb"`
	CapacityGB int64  `json:"capacity_gb"`
	Writable   bool   `json:"accessible"`
}

// descPrefix starts the description fm_vsensor_image_import writes on
// the items it creates, so an image is recognised (with its version)
// whatever name it was given.
const descPrefix = "Corelight virtual sensor "

var versionInDesc = regexp.MustCompile(`^` + descPrefix + `(\S+)`)

// ImageDescription is the description an import writes on a new item.
func ImageDescription(p *Probe) string {
	d := descPrefix + p.Version + ", imported by fleet-mcp from " + p.FileName
	if p.SHA256 != "" {
		d += " (SHA-256 " + p.SHA256 + ")"
	}
	return d
}

// SensorImage reports whether a library item is a Corelight virtual
// sensor image, and returns it: an OVF template whose description an
// import wrote, or whose name says Corelight.
func SensorImage(it library.Item, libName string) (Image, bool) {
	if it.Type != "ovf" {
		return Image{}, false
	}
	desc := ""
	if it.Description != nil {
		desc = *it.Description
	}
	version := ""
	if m := versionInDesc.FindStringSubmatch(desc); m != nil {
		version = strings.TrimSuffix(m[1], ",")
	} else {
		n := strings.ToLower(it.Name)
		if !strings.Contains(n, "corelight") || strings.Contains(n, "fleet") {
			return Image{}, false
		}
	}
	if version == "" {
		version = VersionFromName(it.Name)
	}
	return Image{
		Name: it.Name, ID: it.ID, Library: libName, Version: version,
		SizeBytes: it.Size, Created: it.CreationTime, Description: desc,
	}, true
}

// Libraries lists the local content libraries (all, or the one named) and
// the sensor images in each, newest version first.
func (s *Session) Libraries(ctx context.Context, name string) ([]Library, error) {
	libs, err := s.Library.GetLibraries(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing content libraries: %w", err)
	}
	var out []Library
	for _, l := range libs {
		if name != "" && !strings.EqualFold(l.Name, name) {
			continue
		}
		lib := Library{Name: l.Name, ID: l.ID, Type: l.Type, Images: []Image{}}
		for _, sb := range l.Storage {
			if sb.DatastoreID == "" {
				continue
			}
			if ds, err := s.Datastore(ctx, sb.DatastoreID); err == nil {
				lib.Datastores = append(lib.Datastores, ds)
			} else {
				lib.Datastores = append(lib.Datastores, Datastore{ID: sb.DatastoreID})
			}
		}
		items, err := s.Library.GetLibraryItems(ctx, l.ID)
		if err != nil {
			return nil, fmt.Errorf("listing items of library %s: %w", l.Name, err)
		}
		for _, it := range items {
			img, ok := SensorImage(it, l.Name)
			if !ok {
				lib.OtherItems++
				continue
			}
			lib.Images = append(lib.Images, img)
		}
		sort.SliceStable(lib.Images, func(i, j int) bool {
			return CompareVersions(lib.Images[i].Version, lib.Images[j].Version) > 0
		})
		out = append(out, lib)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Datastore reads a datastore by managed object ID (datastore-342).
func (s *Session) Datastore(ctx context.Context, id string) (Datastore, error) {
	ref := types.ManagedObjectReference{Type: "Datastore", Value: id}
	var m mo.Datastore
	if err := property.DefaultCollector(s.Vim).RetrieveOne(ctx, ref, []string{"name", "summary"}, &m); err != nil {
		return Datastore{}, err
	}
	return Datastore{
		Name: m.Summary.Name, ID: id, FreeGB: m.Summary.FreeSpace >> 30, CapacityGB: m.Summary.Capacity >> 30,
		Writable: m.Summary.Accessible,
	}, nil
}

// FindDatastore looks a datastore up by name, in every datacenter.
func (s *Session) FindDatastore(ctx context.Context, name string) (Datastore, error) {
	m := view.NewManager(s.Vim)
	v, err := m.CreateContainerView(ctx, s.Vim.ServiceContent.RootFolder, []string{"Datastore"}, true)
	if err != nil {
		return Datastore{}, fmt.Errorf("listing datastores: %w", err)
	}
	defer func() { _ = v.Destroy(context.Background()) }()
	var all []mo.Datastore
	if err := v.Retrieve(ctx, []string{"Datastore"}, []string{"name"}, &all); err != nil {
		return Datastore{}, fmt.Errorf("listing datastores: %w", err)
	}
	var names []string
	for _, d := range all {
		if d.Name == name {
			return s.Datastore(ctx, d.Self.Value)
		}
		names = append(names, d.Name)
	}
	sort.Strings(names)
	return Datastore{}, fmt.Errorf("no datastore named %q; datastores: %s", name, strings.Join(names, ", "))
}

// FindImage finds a sensor image by name (or ID) in the named library.
func (s *Session) FindImage(ctx context.Context, libName, image string) (*library.Item, error) {
	l, err := s.Library.GetLibraryByName(ctx, libName)
	if err != nil {
		return nil, fmt.Errorf("content library %q: %w", libName, err)
	}
	items, err := s.Library.GetLibraryItems(ctx, l.ID)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].Name == image || items[i].ID == image {
			return &items[i], nil
		}
	}
	return nil, fmt.Errorf("no item %q in content library %s", image, libName)
}

// ImageOVF downloads an image's OVF descriptor from its library and parses
// it. vCenter rewrites the descriptor on import but keeps the properties.
func (s *Session) ImageOVF(ctx context.Context, itemID string) (*OVF, error) {
	sid, err := s.Library.CreateLibraryItemDownloadSession(ctx, library.Session{LibraryItemID: itemID})
	if err != nil {
		return nil, fmt.Errorf("opening a download session: %w", err)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Library.DeleteLibraryItemDownloadSession(c, sid)
	}()
	files, err := s.Library.ListLibraryItemDownloadSessionFile(ctx, sid)
	if err != nil {
		return nil, err
	}
	name := ""
	for _, f := range files {
		if strings.HasSuffix(strings.ToLower(f.Name), ".ovf") {
			name = f.Name
		}
	}
	if name == "" {
		return nil, errors.New("the library item has no .ovf file")
	}
	if _, err := s.Library.PrepareLibraryItemDownloadSessionFile(ctx, sid, name); err != nil {
		return nil, err
	}
	var f *library.DownloadFile
	for i := 0; i < 60; i++ {
		if f, err = s.Library.GetLibraryItemDownloadSessionFile(ctx, sid, name); err != nil {
			return nil, err
		}
		if f.Status == "PREPARED" || f.Status == "ERROR" {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if f == nil || f.Status != "PREPARED" || f.DownloadEndpoint == nil {
		return nil, fmt.Errorf("vCenter did not prepare %s for download", name)
	}
	u, err := s.Rest.Client.ParseURL(f.DownloadEndpoint.URI)
	if err != nil {
		return nil, err
	}
	rc, _, err := s.Rest.Client.Download(ctx, u, &soap.DefaultDownload)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", name, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, 4<<20))
	if err != nil {
		return nil, err
	}
	return ParseOVF(b)
}
