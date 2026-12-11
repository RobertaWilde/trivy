package image

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

func TestArtifact_mergeLayerOSes(t *testing.T) {
	alpineOS := types.OS{Family: types.Alpine, Name: "3.19.1"}
	debianOS := types.OS{Family: types.Debian, Name: "12.5"}

	tests := []struct {
		name      string
		layerKeys []string
		cached    map[string]types.OS
		analyzed  map[string]types.OS
		want      types.OS
		wantErr   string
	}{
		{
			name:      "all layers analyzed in this run",
			layerKeys: []string{"sha256:layer1", "sha256:layer2"},
			analyzed: map[string]types.OS{
				"sha256:layer1": alpineOS,
				"sha256:layer2": {}, // no OS file in this layer
			},
			want: alpineOS,
		},
		{
			name:      "cached base layer is included",
			layerKeys: []string{"sha256:layer1", "sha256:layer2"},
			cached: map[string]types.OS{
				"sha256:layer1": alpineOS,
			},
			analyzed: map[string]types.OS{
				"sha256:layer2": {}, // only the upper layer was analyzed
			},
			want: alpineOS,
		},
		{
			name:      "layers are merged in layer order, not in analysis order",
			layerKeys: []string{"sha256:layer1", "sha256:layer2"},
			analyzed: map[string]types.OS{
				"sha256:layer1": debianOS,
				"sha256:layer2": {Family: types.Debian, Name: "12.9"},
			},
			// Debian is overwritten by later merges (see OS.Merge), so the upper
			// layer wins. The result must follow the layer order regardless of
			// the order in which the parallel analysis happened to finish.
			want: types.OS{Family: types.Debian, Name: "12.9"},
		},
		{
			name:      "layer missing from both analysis and cache",
			layerKeys: []string{"sha256:layer1"},
			wantErr:   "failed to get the layer",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := cache.NewMemoryCache()
			for key, os := range tt.cached {
				require.NoError(t, c.PutBlob(t.Context(), key, types.BlobInfo{
					SchemaVersion: types.BlobJSONSchemaVersion,
					OS:            os,
				}))
			}

			a := Artifact{cache: c}
			got, err := a.mergeLayerOSes(t.Context(), tt.layerKeys, tt.analyzed)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
