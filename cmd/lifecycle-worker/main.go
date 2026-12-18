// Command lifecycle-worker is the static Linux inventory reader shipped inside Copa.
package main

import (
	"log"

	"github.com/project-copacetic/copacetic/pkg/lifecycle/discovery"
)

func main() {
	if err := discovery.Worker(); err != nil {
		log.Fatal(err)
	}
}
