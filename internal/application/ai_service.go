package application

// AIService composes the AI chat, draft, and review use cases behind one value
// so delivery layers can depend on a single AI service.
type AIService struct {
	*AIChatService
	*AIDraftService
	*AIReviewService
}

// NewAIService combines the AI use case services. Callers construct each
// service with its own dependencies and pass them here.
func NewAIService(chat *AIChatService, drafts *AIDraftService, review *AIReviewService) *AIService {
	return &AIService{
		AIChatService:   chat,
		AIDraftService:  drafts,
		AIReviewService: review,
	}
}
