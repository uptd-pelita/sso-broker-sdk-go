package memory_test

import (
	"testing"

	"github.com/uptd-pelita/sso-broker-sdk-go/store/memory"
	"github.com/uptd-pelita/sso-broker-sdk-go/store/storetest"
)

func TestContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Store { return memory.New() })
}
