package tools

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlagermann/fleet-mcp/internal/audit"
	"github.com/jlagermann/fleet-mcp/internal/secrets"
	"github.com/jlagermann/fleet-mcp/internal/vsphere"
)

// vsphereTarget selects the vCenter a tool call acts on.
type vsphereTarget struct {
	VSphere string `json:"vsphere,omitempty" jsonschema:"name of the vCenter in vsphere.json; omit for the default"`
}

// vsphereSession logs in to the named vCenter with the password from the
// secret store. Close it when done.
func (d *Deps) vsphereSession(ctx context.Context, name string, write bool) (*vsphere.Session, error) {
	if d.VSphere == nil || d.Secrets == nil {
		return nil, errors.New("vSphere tools need vsphere.json and the secret store")
	}
	ep, err := d.VSphere.Get(name)
	if err != nil {
		return nil, err
	}
	if write && ep.ReadOnly {
		return nil, fmt.Errorf("vCenter %s is read-only (read_only in %s); changes are refused", ep.Name, d.VSphere.Path())
	}
	pw, err := d.Secrets.GetString(ep.Host(), secrets.VSpherePassword)
	if err != nil {
		return nil, fmt.Errorf("vCenter %s: %w", ep.Name, err)
	}
	return vsphere.Connect(ctx, ep, pw, "fleet-mcp")
}

// imageNotes are what every image listing should tell the user.
var imageNotes = []string{
	"Corelight Cloud may have a newer image than the newest one here; fm_vsensor_image_import adds one from its download URL.",
	"Virtual sensor images are not built for every release: a newly deployed sensor upgrades itself on first boot when a newer version is available, which can take a few hours.",
	"In production keep Fleet Manager at or above the sensor version (including the version the sensor will upgrade to); a newer sensor still works, but its new features may not be supported in Fleet Manager yet.",
}

func registerVSensorImages(s *mcp.Server, d *Deps) {
	type args struct {
		vsphereTarget
		Library string `json:"library,omitempty" jsonschema:"content library name (default: library in vsphere.json; empty there lists every library)"`
		Image   string `json:"image,omitempty" jsonschema:"an image's name or ID: also return its vApp properties, networks and hardware from its OVF descriptor"`
	}
	mcp.AddTool(s, &mcp.Tool{
		Name: "fm_vsensor_images",
		Description: "List the Corelight virtual sensor images (OVF templates) in vCenter content libraries, newest version first, with each library's datastore and free space. " +
			"With image, also read that image's vApp properties (their keys differ between versions), networks and hardware. " +
			"Use it to ask the user which image to deploy. If the library does not exist, recommend creating one with fm_vsensor_image_import. Read-only.",
		Annotations: readOnly("List virtual sensor images"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, a args) (*mcp.CallToolResult, any, error) {
		sess, err := d.vsphereSession(ctx, a.VSphere, false)
		if err != nil {
			return nil, nil, err
		}
		defer sess.Close()
		lib := a.Library
		if lib == "" {
			lib = sess.Endpoint.Library
		}
		libs, err := sess.Libraries(ctx, lib)
		if err != nil {
			return nil, nil, err
		}
		out := map[string]any{"vsphere": sess.Endpoint.Name, "libraries": libs}
		notes := append([]string(nil), imageNotes...)
		if lib != "" && len(libs) == 0 {
			all, _ := sess.Libraries(ctx, "")
			var names []string
			for _, l := range all {
				names = append(names, l.Name)
			}
			out["missing_library"] = lib
			out["other_libraries"] = names
			notes = append([]string{fmt.Sprintf("There is no content library named %s. Recommend creating one: fm_vsensor_image_import with create_library_on_datastore creates it while importing the first image.", lib)}, notes...)
		}
		for _, l := range libs {
			if len(l.Images) > 0 {
				out["newest"] = l.Images[0]
				break
			}
		}
		if a.Image != "" {
			if lib == "" {
				return nil, nil, errors.New("name the library holding the image")
			}
			it, err := sess.FindImage(ctx, lib, a.Image)
			if err != nil {
				return nil, nil, err
			}
			ovf, err := sess.ImageOVF(ctx, it.ID)
			if err != nil {
				return nil, nil, fmt.Errorf("reading %s's OVF descriptor: %w", it.Name, err)
			}
			img, isImage := vsphere.SensorImage(*it, lib)
			detail := map[string]any{"name": it.Name, "id": it.ID, "version": img.Version, "ovf": ovf}
			if img.Description != "" {
				detail["description"] = img.Description
			}
			if !isImage {
				notes = append(notes, it.Name+" is not recognised as a Corelight sensor image (no import description, and its name does not say Corelight).")
			}
			out["image"] = detail
		}
		res, err := jsonResult(out, notes...)
		return res, nil, err
	})
}

func registerVSensorImageImport(s *mcp.Server, d *Deps) {
	t, f := true, false
	type args struct {
		vsphereTarget
		Library           string `json:"library,omitempty" jsonschema:"content library to add the image to (default: library in vsphere.json)"`
		ItemName          string `json:"item_name,omitempty" jsonschema:"name for the new library item (default: corelight-release-<version>-vmware)"`
		CreateLibraryOnDS string `json:"create_library_on_datastore,omitempty" jsonschema:"when the library does not exist, create it as a local library on this datastore"`
		Status            bool   `json:"status,omitempty" jsonschema:"only report an import that was still running (read-only); needs item_name"`
		WaitMinutes       int    `json:"wait_minutes,omitempty" jsonschema:"how long the confirmed call waits for vCenter to finish (default 20, max 25); the import keeps running in vCenter either way"`
		ConfirmToken      string `json:"confirm_token,omitempty" jsonschema:"the confirm_token from this import's preview; when it matches, the import starts"`
	}
	mcp.AddTool(s, &mcp.Tool{
		Name: "fm_vsensor_image_import",
		Description: "Import a Corelight virtual sensor image (.ova) into a vCenter content library from its Corelight Cloud download URL. vCenter downloads the image itself; nothing passes through this machine. " +
			"The URL is a signed, expiring link: the user stores it at a hidden prompt (" + secrets.Command("secret", "set", secrets.SensorImageURL) + "), never in the chat. " +
			"The preview reads the start of the OVA: version, size, the OVA's published SHA-256, the link's expiry, the OVF properties, and the manifest. The import creates the library if asked, has vCenter pull the image, waits, checks the imported disks against the manifest, and deletes the stored URL. " +
			"Two steps: call without confirm_token for a preview; after the user approves, call again with the same arguments plus confirm_token.",
		Annotations: &mcp.ToolAnnotations{Title: "Import virtual sensor image", DestructiveHint: &f, OpenWorldHint: &t},
	}, func(ctx context.Context, req *mcp.CallToolRequest, a args) (*mcp.CallToolResult, any, error) {
		if a.Status {
			if a.ItemName == "" {
				return nil, nil, errors.New("status needs item_name")
			}
			sess, err := d.vsphereSession(ctx, a.VSphere, false)
			if err != nil {
				return nil, nil, err
			}
			defer sess.Close()
			lib := a.Library
			if lib == "" {
				lib = sess.Endpoint.Library
			}
			st, err := sess.ImportStatus(ctx, lib, a.ItemName)
			if err != nil {
				return nil, nil, err
			}
			if e, ok := st["error"].(string); ok {
				st["error"] = vsphere.Scrub(e, d.imageURL())
			}
			res, err := jsonResult(st)
			return res, nil, err
		}

		raw, err := d.Secrets.GetString("", secrets.SensorImageURL)
		if err != nil {
			return nil, nil, err
		}
		sess, err := d.vsphereSession(ctx, a.VSphere, true)
		if err != nil {
			return nil, nil, err
		}
		defer sess.Close()
		probe, err := vsphere.ProbeURL(ctx, nil, raw)
		if err != nil {
			return nil, nil, err
		}
		opts := vsphere.ImportOptions{Library: a.Library, ItemName: a.ItemName, CreateOnDatastore: a.CreateLibraryOnDS}
		if opts.Library == "" {
			opts.Library = sess.Endpoint.Library
		}
		plan, err := sess.PlanImport(ctx, probe, opts)
		if err != nil {
			return nil, nil, err
		}
		token := ConfirmToken(sess.Endpoint.Name, "fm_vsensor_image_import", opts, plan.State())
		if a.ConfirmToken == "" {
			out := map[string]any{"preview": true, "plan": plan}
			if len(plan.Blockers) > 0 {
				out["next"] = "Resolve the blockers first; nothing can be imported yet."
			} else {
				out["confirm_token"] = issueToken(token)
				out["next"] = "Show the image (version, size, expiry), library and steps to the user. After the user approves, call fm_vsensor_image_import again with the same arguments plus confirm_token."
			}
			res, err := jsonResult(out)
			return res, nil, err
		}
		if a.ConfirmToken != token {
			return nil, nil, errors.New("confirm_token does not match these arguments, or the URL, library or image changed since the preview; preview again")
		}
		if err := redeemToken(token); err != nil {
			return nil, nil, err
		}

		wait := a.WaitMinutes
		if wait <= 0 {
			wait = 20
		}
		if wait > maxWaitMinutes {
			wait = maxWaitMinutes
		}
		wctx, cancel := context.WithTimeout(ctx, time.Duration(wait)*time.Minute)
		defer cancel()
		result, runErr := sess.Import(wctx, plan, raw, importProgress(ctx, req))

		rec := audit.Record{Fleet: "vsphere:" + sess.Endpoint.Name, User: sess.Endpoint.Username, Tool: "fm_vsensor_image_import",
			Body: map[string]any{"library": plan.Library, "create_library": plan.CreateLibrary, "item": plan.ItemName, "version": probe.Version, "url": vsphere.SanitizeURL(raw), "result": result}, Token: token}
		if runErr != nil {
			rec.Error = runErr.Error()
		}
		auditErr := d.Audit.Write(rec)

		out := map[string]any{"executed": runErr == nil, "vsphere": sess.Endpoint.Name, "result": result}
		var notes []string
		switch {
		case runErr != nil:
			out["error"] = runErr.Error()
			out["next"] = "Nothing was left behind unless the result names an item. The stored URL was kept: check its expiry, then preview again."
		case result.State == "DONE":
			if err := d.Secrets.Delete("", secrets.SensorImageURL); err != nil {
				notes = append(notes, "could not delete the stored image URL: "+err.Error())
			} else {
				out["url_deleted"] = true
			}
			out["next"] = "The image is ready. List it with fm_vsensor_images (with image for its vApp properties)."
		default:
			out["next"] = fmt.Sprintf("vCenter is still downloading (%d%%). Follow it with fm_vsensor_image_import status=true item_name=%s; the stored URL is kept until the import is confirmed.", result.Progress, result.ItemName)
		}
		if auditErr != nil {
			notes = append(notes, "WARNING: audit log write failed: "+auditErr.Error())
		}
		res, err := jsonResult(out, notes...)
		if runErr != nil && res != nil {
			res.IsError = true
		}
		return res, nil, err
	})
}

// imageURL returns the stored image URL, or "" (for scrubbing errors).
func (d *Deps) imageURL() string {
	if d.Secrets == nil {
		return ""
	}
	v, _ := d.Secrets.GetString("", secrets.SensorImageURL)
	return v
}

// importProgress reports vCenter's download progress as MCP progress.
func importProgress(ctx context.Context, req *mcp.CallToolRequest) func(int64) {
	if req == nil || req.Session == nil || req.Params == nil {
		return nil
	}
	tok := req.Params.GetProgressToken()
	if tok == nil {
		return nil
	}
	return func(pct int64) {
		_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: tok, Progress: float64(pct), Total: 100, Message: fmt.Sprintf("vCenter download %d%%", pct)})
	}
}
