package middleware

import (
	"net/http"
	"strings"

	"auth/internal/model"
	"auth/internal/service"
	"github.com/gin-gonic/gin"
)

const (
	keyUserID = "user_id"
	keyRole   = "role"
)

// AuthRequired extracts the Bearer token, validates it, and sets user_id + role in context.
func AuthRequired(svc *service.Service) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing or invalid authorization header"})
			return
		}

		tokenStr := strings.TrimPrefix(header, "Bearer ")
		claims, err := svc.ValidateAccess(tokenStr)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			return
		}

		c.Set(keyUserID, claims.UserID)
		c.Set(keyRole, claims.Role)
		c.Next()
	}
}

// RoleRequired checks that the authenticated user has the required role.
func RoleRequired(role model.Role) gin.HandlerFunc {
	return func(c *gin.Context) {
		r, exists := c.Get(keyRole)
		if !exists {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
			return
		}
		if model.Role(r.(string)) != role {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
			return
		}
		c.Next()
	}
}
