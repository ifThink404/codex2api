package antidistill

// systemSkeletonFlags names the reasons a request carries no usable system
// skeleton, which is the axis most traffic would otherwise key a pipeline on.
// An empty string means the skeleton itself was usable.
func systemSkeletonFlags(in RequestInput) string {
	flags := ""
	add := func(name string) {
		if flags != "" {
			flags += ","
		}
		flags += name
	}
	if in.SystemSkeletonHash == ([16]byte{}) {
		add("none")
	}
	if in.SystemSkeletonGeneric {
		add("generic")
	}
	if in.SystemSkeletonOversize {
		add("oversize")
	}
	if in.SystemStableBytes < minTemplateSystemBytes {
		add("short")
	}
	if in.UserWrapperEligible {
		add("wrapper_ok")
	}
	if in.ResponseFormatKind == ResponseFormatCustomSchema {
		add("schema_ok")
	}
	return flags
}
