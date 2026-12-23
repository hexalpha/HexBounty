package graph

import (
	"hexbounty/pkg/config"
	"hexbounty/pkg/controller"
	"hexbounty/pkg/database"
	"hexbounty/pkg/database/knowledge"
	"hexbounty/pkg/graph/subscriptions"
	"hexbounty/pkg/providers"
	"hexbounty/pkg/server/auth"
	"hexbounty/pkg/server/update"
	"hexbounty/pkg/templates"
	"hexbounty/pkg/timezone"

	"github.com/sirupsen/logrus"
	"github.com/vxcontrol/cloud/anonymizer"
)

// This file will not be regenerated automatically.
//
// It serves as dependency injection for your app, add any dependencies you require here.

type Resolver struct {
	DB              database.Querier
	Config          *config.Config
	Logger          *logrus.Entry
	TokenCache      *auth.TokenCache
	DefaultPrompter templates.Prompter
	ProvidersCtrl   providers.ProviderController
	Controller      controller.FlowController
	Subscriptions   subscriptions.SubscriptionsController
	Knowledge       knowledge.KnowledgeStore
	Replacer        anonymizer.Replacer
	Updates         *update.Service
	Timezones       *timezone.Catalog
}
