package oci

import "testing"

func TestPCModuleLinkerBinding(t *testing.T) {
	for _, tt := range []struct{ id, name, libdir, flags, want string }{
		{"rainlib", "rainlib", "/usr/lib", "-L${libdir} -lrain", "librain"},
		{"rainlib", "other", "/usr/lib", "-L${libdir} -lrain", ""},
		{"libcloud", "Cloud", "/usr/lib", "-lcloud", "libcloud"},
		{"libcloud", "Cloud", "/opt/lib", "-lcloud", ""},
		{"cloud", "cloud", "/usr/lib", "-L/other -lcloud", ""},
		{"cloud", "cloud", "/usr/lib", "-lcloud -lrain", ""},
		{"cloud", "cloud", "/usr/lib", "-L${absent} -lcloud", ""},
		{"cloud", "cloud", "/usr/lib", "-lcloud\nVersion: 9.9.9", ""},
	} {
		input := "libdir=" + tt.libdir + "\nName: " + tt.name + "\nVersion: 2.17.0\nLibs: " + tt.flags
		stem, version := pcLibrary("usr/lib/aarch64-linux-gnu/pkgconfig/"+tt.id+".pc", []byte(input))
		if stem != tt.want || stem != "" && version != "2.17.0" {
			t.Fatalf("%v yielded %q %q", tt, stem, version)
		}
	}
}
