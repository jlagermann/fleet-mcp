package vsphere

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vmware/govmomi/vapi/library"
)

// ImportOptions say where an image from a download URL goes.
type ImportOptions struct {
	// Library is the content library's name.
	Library string `json:"library"`
	// ItemName is the new item's name (default
	// corelight-release-<version>-vmware).
	ItemName string `json:"item_name,omitempty"`
	// CreateOnDatastore creates the library on this datastore when it
	// does not exist.
	CreateOnDatastore string `json:"create_library_on_datastore,omitempty"`
}

// ImportPlan is the preview of an import.
type ImportPlan struct {
	VSphere       string     `json:"vsphere"`
	Library       string     `json:"library"`
	LibraryID     string     `json:"library_id,omitempty"`
	CreateLibrary bool       `json:"create_library,omitempty"`
	Datastore     *Datastore `json:"datastore,omitempty"`
	ItemName      string     `json:"item_name"`
	// FileName is the name the OVA is given in the library. It must not
	// be taken from the URL: vCenter refuses a file name containing the
	// signed URL's query string (HTTP 500, empty body).
	FileName string   `json:"file_name"`
	Source   *Probe   `json:"source"`
	Steps    []string `json:"steps"`
	Warnings []string `json:"warnings,omitempty"`
	Blockers []string `json:"blockers,omitempty"`
}

// State identifies what the preview saw, for the confirm token.
func (p *ImportPlan) State() any {
	return []any{p.LibraryID, p.CreateLibrary, p.ItemName, p.Source.URLFingerprint, p.Source.Size, p.Source.SHA256, len(p.Blockers)}
}

// DefaultItemName is the library item name for an image version.
func DefaultItemName(version string) string {
	if version == "" {
		return ""
	}
	return "corelight-release-" + version + "-vmware"
}

// PlanImport checks an import of the probed image without changing
// anything.
func (s *Session) PlanImport(ctx context.Context, probe *Probe, opts ImportOptions) (*ImportPlan, error) {
	if opts.Library == "" {
		return nil, errors.New("no content library named: pass library, or set library for this vCenter in vsphere.json")
	}
	p := &ImportPlan{VSphere: s.Endpoint.Name, Library: opts.Library, Source: probe}
	p.ItemName = opts.ItemName
	if p.ItemName == "" {
		p.ItemName = DefaultItemName(probe.Version)
	}
	if p.ItemName == "" {
		p.Blockers = append(p.Blockers, "the image version could not be read from the file name; pass item_name")
	}
	p.FileName = p.ItemName + ".ova"

	libs, err := s.Library.GetLibraries(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing content libraries: %w", err)
	}
	var lib *library.Library
	for i := range libs {
		if strings.EqualFold(libs[i].Name, opts.Library) {
			lib = &libs[i]
		}
	}
	switch {
	case lib != nil:
		p.Library, p.LibraryID = lib.Name, lib.ID
		if lib.Type != "LOCAL" {
			p.Blockers = append(p.Blockers, fmt.Sprintf("content library %s is a %s library; images can only be added to a local library", lib.Name, lib.Type))
		}
		for _, sb := range lib.Storage {
			if sb.DatastoreID != "" {
				if ds, err := s.Datastore(ctx, sb.DatastoreID); err == nil {
					p.Datastore = &ds
					break
				}
			}
		}
		if p.ItemName != "" {
			items, err := s.Library.GetLibraryItems(ctx, lib.ID)
			if err != nil {
				return nil, err
			}
			for _, it := range items {
				if strings.EqualFold(it.Name, p.ItemName) {
					p.Blockers = append(p.Blockers, fmt.Sprintf("content library %s already has an item named %s; pass another item_name, or delete the old item in vCenter first", lib.Name, it.Name))
				}
			}
		}
	case opts.CreateOnDatastore == "":
		var names []string
		for _, l := range libs {
			names = append(names, l.Name)
		}
		p.Blockers = append(p.Blockers, fmt.Sprintf("there is no content library named %s (libraries: %s). Creating one is recommended: pass create_library_on_datastore with the datastore to keep images on", opts.Library, orNone(names)))
	default:
		ds, err := s.FindDatastore(ctx, opts.CreateOnDatastore)
		if err != nil {
			p.Blockers = append(p.Blockers, err.Error())
		} else {
			p.CreateLibrary, p.Datastore = true, &ds
		}
	}

	if p.Datastore != nil {
		need := probe.Size>>30 + 1
		switch {
		case !p.Datastore.Writable:
			p.Blockers = append(p.Blockers, fmt.Sprintf("datastore %s is not accessible", p.Datastore.Name))
		case p.Datastore.FreeGB < need+need/10:
			p.Blockers = append(p.Blockers, fmt.Sprintf("datastore %s has %d GB free; the image needs about %d GB", p.Datastore.Name, p.Datastore.FreeGB, need))
		}
	}
	if probe.Expires != nil {
		left := time.Until(*probe.Expires)
		switch {
		case left <= 0:
			p.Blockers = append(p.Blockers, "the download URL has expired; get a new one from Corelight Cloud and store it again")
		case left < time.Hour:
			p.Warnings = append(p.Warnings, fmt.Sprintf("the download URL expires in %d minutes; the import must start before then", int(left.Minutes())))
		}
	}
	switch {
	case probe.Manifest == nil:
		p.Warnings = append(p.Warnings, "the OVA has no manifest, so the imported disks cannot be verified")
	case !probe.ManifestOK:
		p.Blockers = append(p.Blockers, "the OVF descriptor at the URL does not match the OVA's manifest; the file may be damaged")
	}
	if probe.SHA256 == "" {
		p.Warnings = append(p.Warnings, "the download server did not publish the OVA's SHA-256; the disks are still checked against the manifest")
	}

	if p.CreateLibrary {
		p.Steps = append(p.Steps, fmt.Sprintf("create local content library %s on datastore %s", p.Library, p.Datastore.Name))
	}
	p.Steps = append(p.Steps,
		fmt.Sprintf("create library item %s (OVF template)", p.ItemName),
		fmt.Sprintf("have vCenter download the %.1f GB OVA straight from the URL as %s (nothing passes through this machine)", float64(probe.Size)/(1<<30), p.FileName),
		"wait for vCenter to finish (about 10 minutes at 30 MB/s), reporting progress",
		"check the imported disks' SHA-256 against the OVA's manifest",
		"delete the stored download URL (sensor-image-url)",
	)
	return p, nil
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

// ImportResult says what an import did.
type ImportResult struct {
	Library        string   `json:"library"`
	ItemName       string   `json:"item_name"`
	ItemID         string   `json:"item_id,omitempty"`
	Version        string   `json:"version,omitempty"`
	CreatedLibrary bool     `json:"created_library,omitempty"`
	State          string   `json:"state"` // DONE, ACTIVE (still running), ERROR
	Progress       int64    `json:"progress_percent"`
	SessionID      string   `json:"update_session_id,omitempty"`
	Seconds        int      `json:"seconds"`
	Verified       []string `json:"verified,omitempty"`
	Mismatched     []string `json:"mismatched,omitempty"`
	Unchecked      []string `json:"unchecked,omitempty"`
}

// Import runs a plan. rawURL is the download URL; it is passed to vCenter
// and scrubbed from every error. progress, if set, is called as vCenter
// reports progress. When ctx ends before vCenter finishes, the import
// keeps running in vCenter and the result has State ACTIVE.
func (s *Session) Import(ctx context.Context, p *ImportPlan, rawURL string, progress func(pct int64)) (res *ImportResult, err error) {
	if len(p.Blockers) > 0 {
		return nil, errors.New("the plan has blockers")
	}
	start := time.Now()
	res = &ImportResult{Library: p.Library, ItemName: p.ItemName, Version: p.Source.Version}
	defer func() {
		res.Seconds = int(time.Since(start).Seconds())
		if err != nil {
			err = errors.New(Scrub(err.Error(), rawURL))
		}
	}()

	libID := p.LibraryID
	if p.CreateLibrary {
		libID, err = s.Library.CreateLibrary(ctx, library.Library{
			Name: p.Library, Type: "LOCAL",
			Storage: []library.StorageBacking{{DatastoreID: p.Datastore.ID, Type: "DATASTORE"}},
		})
		if err != nil {
			return res, fmt.Errorf("creating content library %s: %w", p.Library, err)
		}
		res.CreatedLibrary = true
	}
	desc := ImageDescription(p.Source)
	res.ItemID, err = s.Library.CreateLibraryItem(ctx, library.Item{Name: p.ItemName, Type: "ovf", LibraryID: libID, Description: &desc})
	if err != nil {
		return res, fmt.Errorf("creating library item %s: %w", p.ItemName, err)
	}
	cleanup := func(sid string) {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if sid != "" {
			_ = s.Library.CancelLibraryItemUpdateSession(c, sid)
			_ = s.Library.DeleteLibraryItemUpdateSession(c, sid)
		}
		_ = s.Library.DeleteLibraryItem(c, &library.Item{ID: res.ItemID})
		res.ItemID = ""
	}
	sid, err := s.Library.CreateLibraryItemUpdateSession(ctx, library.Session{LibraryItemID: res.ItemID})
	if err != nil {
		cleanup("")
		return res, fmt.Errorf("opening an update session: %w", err)
	}
	res.SessionID = sid
	_, err = s.Library.AddLibraryItemFile(ctx, sid, library.UpdateFile{
		Name: p.FileName, SourceType: "PULL", Size: p.Source.Size,
		SourceEndpoint: &library.TransferEndpoint{URI: rawURL, SSLCertificateThumbprint: p.Source.SourceThumbprintSHA1},
	})
	if err != nil {
		cleanup(sid)
		return res, fmt.Errorf("asking vCenter to pull the image: %w", err)
	}
	if err = s.Library.CompleteLibraryItemUpdateSession(ctx, sid); err != nil {
		cleanup(sid)
		return res, fmt.Errorf("starting the pull: %w", err)
	}
	res.State = "ACTIVE"
	for {
		st, gerr := s.Library.GetLibraryItemUpdateSession(ctx, sid)
		if gerr == nil {
			res.State, res.Progress = st.State, st.ClientProgress
			if progress != nil {
				progress(st.ClientProgress)
			}
			switch st.State {
			case "DONE":
				res.Progress = 100
				err = s.verify(ctx, p, res)
				return res, err
			case "ERROR", "CANCELED":
				msg := "no reason given"
				if st.ErrorMessage != nil {
					msg = st.ErrorMessage.Error()
				}
				cleanup(sid)
				return res, fmt.Errorf("vCenter's download failed (%s): %s", st.State, msg)
			}
		}
		select {
		case <-ctx.Done():
			// The pull continues in vCenter; report it as still running.
			return res, nil
		case <-time.After(10 * time.Second):
		}
	}
}

// verify compares the imported files with the OVA's manifest. vCenter
// rewrites the OVF descriptor, so that file was checked against the
// manifest when it was read from the URL instead.
func (s *Session) verify(ctx context.Context, p *ImportPlan, res *ImportResult) error {
	files, err := s.Library.ListLibraryItemFiles(ctx, res.ItemID)
	if err != nil {
		return fmt.Errorf("listing the imported files: %w", err)
	}
	for _, f := range files {
		want, ok := p.Source.Manifest[f.Name]
		switch {
		case strings.HasSuffix(strings.ToLower(f.Name), ".ovf"):
			if p.Source.ManifestOK {
				res.Verified = append(res.Verified, f.Name+" (as downloaded; vCenter rewrites the descriptor)")
			} else {
				res.Unchecked = append(res.Unchecked, f.Name)
			}
		case !ok || f.Checksum == nil || want.Algorithm != "SHA256" || len(f.Checksum.Checksum) != 64:
			// vCenter labels its checksums SHA1 but gives SHA-256 values
			// (64 hex characters); anything else cannot be compared.
			res.Unchecked = append(res.Unchecked, f.Name)
		case strings.EqualFold(f.Checksum.Checksum, want.Hex):
			res.Verified = append(res.Verified, f.Name)
		default:
			res.Mismatched = append(res.Mismatched, f.Name)
		}
	}
	if len(res.Mismatched) > 0 {
		res.State = "ERROR"
		return fmt.Errorf("imported files do not match the OVA's manifest: %s; delete library item %s and import again", strings.Join(res.Mismatched, ", "), res.ItemName)
	}
	return nil
}

// ImportStatus reports an import that was still running when its tool
// call returned: the item's active update session, or its files once done.
func (s *Session) ImportStatus(ctx context.Context, libName, itemName string) (map[string]any, error) {
	it, err := s.FindImage(ctx, libName, itemName)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"library": libName, "item_name": it.Name, "item_id": it.ID, "size_bytes": it.Size}
	ids, err := s.Library.ListLibraryItemUpdateSession(ctx)
	if err == nil {
		for _, id := range ids {
			st, err := s.Library.GetLibraryItemUpdateSession(ctx, id)
			if err == nil && st.LibraryItemID == it.ID {
				out["state"], out["progress_percent"] = st.State, st.ClientProgress
				if st.ErrorMessage != nil {
					out["error"] = st.ErrorMessage.Error()
				}
				return out, nil
			}
		}
	}
	files, err := s.Library.ListLibraryItemFiles(ctx, it.ID)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}
	out["files"] = names
	if len(names) > 0 {
		out["state"] = "DONE"
	} else {
		out["state"] = "EMPTY"
	}
	return out, nil
}
