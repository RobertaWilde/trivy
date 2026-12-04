package flag

// MergeFlagGroup carries the input JSON report files for `trivy merge`.
// The file paths are provided as positional arguments, so the group itself
// exposes no CLI flags; it only forwards the arguments into the options.
type MergeFlagGroup struct{}

type MergeOptions struct {
	// Inputs are the Trivy JSON report files to merge.
	Inputs []string
}

func NewMergeFlagGroup() *MergeFlagGroup {
	return &MergeFlagGroup{}
}

func (fg *MergeFlagGroup) Name() string {
	return "Merge"
}

func (fg *MergeFlagGroup) Flags() []Flagger {
	return nil
}

func (fg *MergeFlagGroup) ToOptions(opts *Options) error {
	opts.MergeOptions = MergeOptions{
		Inputs: opts.args,
	}
	return nil
}
