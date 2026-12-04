package types

// FindingSource identifies one of the input reports that contributed a
// finding during report merging. It is used to attribute merged findings back
// to the scans that discovered them (e.g. a configuration scan and an image
// scan of the same project).
type FindingSource struct {
	// ArtifactName is the ArtifactName of the source report.
	ArtifactName string `json:",omitempty"`
	// ArtifactType is the ArtifactType of the source report.
	ArtifactType ArtifactType `json:",omitempty"`
	// Target is the Result.Target in which the finding appeared in the source report.
	Target string `json:",omitempty"`
}
