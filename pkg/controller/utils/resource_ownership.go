package utils

import "fmt"

// ResourceConflictError returns a formatted error for a resource conflict.
func ResourceConflictError(namespace, name string) error {
	if namespace != "" {
		return fmt.Errorf("resource %s/%s already exists but is not managed by the operator", namespace, name)
	}
	return fmt.Errorf("resource %s already exists but is not managed by the operator", name)
}
