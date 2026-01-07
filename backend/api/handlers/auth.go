package handlers

import (
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/mo7amed04/ipwd-platform/backend/models"
	"github.com/mo7amed04/ipwd-platform/backend/services"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type AuthHandler struct {
    DB        *gorm.DB
    JWTSecret string
}

type RegisterRequest struct {
    Username string `json:"username" binding:"required"`
    Email    string `json:"email" binding:"required"`
    Password string `json:"password" binding:"required"`
}

type LoginRequest struct {
    Email    string `json:"email" binding:"required"`
    Password string `json:"password" binding:"required"`
}

type AuthResponse struct {
    Token    string `json:"token"`
    UserID   uint   `json:"user_id"`
    Username string `json:"username"`
}

func NewAuthHandler(db *gorm.DB, jwtSecret string) *AuthHandler {
    return &AuthHandler{
        DB:        db,
        JWTSecret: jwtSecret,
    }
}

func (h *AuthHandler) Register(c *gin.Context) {
    var req RegisterRequest
    if err := c.ShouldBindJSON(&req); err != nil {
        c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
        return
    }
    
    // Validate username
    if err := services.ValidateUsername(req.Username); err != nil {
        log.Printf("Auth: Username validation failed - %s", err.Message)
        c.JSON(http.StatusBadRequest, gin.H{
            "error": err.Message,
            "field": err.Field,
        })
        return
    }

    // Validate email
    if err := services.ValidateEmail(req.Email); err != nil {
        log.Printf("Auth: Email validation failed - %s", err.Message)
        c.JSON(http.StatusBadRequest, gin.H{
            "error": err.Message,
            "field": err.Field,
        })
        return
    }

    // Validate password strength
    if err := services.ValidatePassword(req.Password); err != nil {
        log.Printf("Auth: Password validation failed - %s", err.Message)
        c.JSON(http.StatusBadRequest, gin.H{
            "error": err.Message,
            "field": err.Field,
        })
        return
    }
    
    // Normalize email and username
    normalizedEmail := services.NormalizeEmail(req.Email)
    normalizedUsername := services.NormalizeUsername(req.Username)
    
    // Check if email already exists
    var existingUser models.User
    if err := h.DB.Where("email = ?", normalizedEmail).First(&existingUser).Error; err == nil {
        log.Printf("Auth: Registration failed - Email already exists: %s", normalizedEmail)
        c.JSON(http.StatusConflict, gin.H{
            "error": "Email already registered",
            "field": "email",
        })
        return
    }
    
    // Check if username already exists
    if err := h.DB.Where("username = ?", normalizedUsername).First(&existingUser).Error; err == nil {
        log.Printf("Auth: Registration failed - Username already taken: %s", normalizedUsername)
        c.JSON(http.StatusConflict, gin.H{
            "error": "Username already taken",
            "field": "username",
        })
        return
    }
    
    // Hash password
    hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
    if err != nil {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to hash password"})
        return
    }
    
    // Create user
    user := models.User{
        Username:     req.Username,
        Email:        req.Email,
        PasswordHash: string(hashedPassword),
    }
    
    if err := h.DB.Create(&user).Error; err != nil {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create user"})
        return
    }
    
    // Generate JWT token
    token, err := h.generateToken(user.ID)
    if err != nil {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
        return
    }
    
    c.JSON(http.StatusCreated, AuthResponse{
        Token:    token,
        UserID:   user.ID,
        Username: user.Username,
    })
}

func (h *AuthHandler) Login(c *gin.Context) {
    var req LoginRequest
    if err := c.ShouldBindJSON(&req); err != nil {
        c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
        return
    }

    // Normalize email
    normalizedEmail := services.NormalizeEmail(req.Email)
    
    // Find user
    var user models.User
    if err := h.DB.Where("email = ?", normalizedEmail).First(&user).Error; err != nil {
        c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
        return
    }
    
    // Check password
    if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
        c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
        return
    }
    
    // Generate JWT token
    token, err := h.generateToken(user.ID)
    if err != nil {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
        return
    }
    
    c.JSON(http.StatusOK, AuthResponse{
        Token:    token,
        UserID:   user.ID,
        Username: user.Username,
    })
}

func (h *AuthHandler) generateToken(userID uint) (string, error) {
    claims := jwt.MapClaims{
        "user_id": userID,
        "exp":     time.Now().Add(time.Hour * 24 * 7).Unix(), // 7 days
    }
    
    token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
    return token.SignedString([]byte(h.JWTSecret))
}

func (h *AuthHandler) DeleteAccount(c *gin.Context) {
	// Get user ID from context (set by AuthMiddleware)
	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return
	}

	log.Printf("Auth: Delete account request for user ID=%v", userID)

	// Start a transaction to ensure all deletions succeed or fail together
	tx := h.DB.Begin()
	if tx.Error != nil {
		log.Printf("Auth: Failed to start transaction: %v", tx.Error)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process request"})
		return
	}

	// Rollback on error
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
			log.Printf("Auth: Transaction rolled back due to panic: %v", r)
		}
	}()

	// Delete all user's scan results
	if err := tx.Where("user_id = ?", userID).Delete(&models.Result{}).Error; err != nil {
		tx.Rollback()
		log.Printf("Auth: Failed to delete user results: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete account data"})
		return
	}

	// Delete all user's reports
	if err := tx.Where("user_id = ?", userID).Delete(&models.Report{}).Error; err != nil {
		tx.Rollback()
		log.Printf("Auth: Failed to delete user reports: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete account data"})
		return
	}

	// Get user details for logging before deletion
	var user models.User
	if err := tx.Where("id = ?", userID).First(&user).Error; err != nil {
		tx.Rollback()
		log.Printf("Auth: Failed to find user: %v", err)
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	// Delete the user account
	if err := tx.Delete(&user).Error; err != nil {
		tx.Rollback()
		log.Printf("Auth: Failed to delete user account: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete account"})
		return
	}

	// Commit the transaction
	if err := tx.Commit().Error; err != nil {
		log.Printf("Auth: Failed to commit transaction: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to complete account deletion"})
		return
	}

	log.Printf("Auth: Account deleted successfully - UserID=%v, Username=%s, Email=%s", 
		user.ID, user.Username, user.Email)

	c.JSON(http.StatusOK, gin.H{
		"message": "Account deleted successfully",
		"user_id": user.ID,
	})
}