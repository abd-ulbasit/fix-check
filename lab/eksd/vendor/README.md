# The vendor's patches

These files are copies, not changed, of what Amazon publishes for EKS Distro. They are the source of the truth table: `truth.py` reads which fix is in which build from them. The tool itself never sees them.

| Files | From | Licence |
|---|---|---|
| `go1.18`, `go1.19`, `go1.20` | [aws/eks-distro-build-tooling](https://github.com/aws/eks-distro-build-tooling), `projects/golang/go/<version>/patches`, commit `1cf3de6` (the last one before they were removed) | Apache-2.0, Copyright Amazon.com, Inc. or its affiliates |
| `k8s-0013.patch` | [aws/eks-distro](https://github.com/aws/eks-distro), `projects/kubernetes/kubernetes/1-27/patches`, tag `v1-27-eks-40` | Apache-2.0, Copyright Amazon.com, Inc. or its affiliates |

The Apache licence is the `LICENSE` file at the top of this repository. The Go patches change and quote the source of Go, Copyright (c) 2009 The Go Authors, under the BSD licence in `LICENSE-GO`. The Kubernetes patch changes the source of Kubernetes, Copyright The Kubernetes Authors, Apache-2.0. Most Go patches are backports of commits by Go authors, who are named in each file.
