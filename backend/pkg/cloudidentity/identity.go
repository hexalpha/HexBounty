// Package cloudidentity isolates the external SDK's primary stack identity.
// Its wire vocabulary belongs to the SDK and must remain compatible with its validators.
package cloudidentity

import "github.com/vxcontrol/cloud/models"

// The SDK lists its primary product component first in its ordered vocabulary.
var PrimaryComponent = models.AllComponentTypes[0]
var PrimaryStack = PrimaryComponent.GetProductStack()
