import logging
from datetime import datetime, timedelta
from typing import Optional, Dict, Any

from flask import Blueprint, request, jsonify, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from backend.database import db, User, UserRole
from backend.oauth import OAuthProviderFactory, OAuthError
from backend.security import (
    generate_jwt_token,
    decode_jwt_token,
    hash_password,
    verify_password,
    validate_email_format,
    validate_password_strength,
    revoke_token,
    is_token_revoked,
)
from backend.utils import validate_gdpr_compliance, sanitize_user_profile_input

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')
logger = logging.getLogger(__name__)


class AuthService:
    def __init__(self):
        self.oauth_factory = OAuthProviderFactory()
        self.token_expiration_minutes = current_app.config.get('JWT_EXPIRATION_MINUTES', 60)
        self.jwt_secret = current_app.config.get('JWT_SECRET_KEY')
        self.jwt_algorithm = current_app.config.get('JWT_ALGORITHM', 'HS256')
        self.serializer = URLSafeTimedSerializer(self.jwt_secret)

    def register_user(self, email: str, password: str, full_name: str, role: str = 'passenger') -> Dict[str, Any]:
        logger.debug(f"Attempting to register user with email: {email}")
        if not validate_email_format(email):
            logger.warning(f"Invalid email format attempted: {email}")
            raise ValueError("Invalid email format.")

        if not validate_password_strength(password):
            logger.warning(f"Weak password attempted for email: {email}")
            raise ValueError("Password does not meet strength requirements.")

        existing_user = User.query.filter_by(email=email.lower()).first()
        if existing_user:
            logger.info(f"Registration attempt with existing email: {email}")
            raise ValueError("Email already registered.")

        hashed_password = hash_password(password)
        user_role = UserRole.get_role(role)
        if not user_role:
            logger.warning(f"Invalid role specified during registration: {role}")
            raise ValueError("Invalid user role specified.")

        new_user = User(
            email=email.lower(),
            password_hash=hashed_password,
            full_name=full_name.strip(),
            role=user_role,
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
            is_active=True,
        )
        db.session.add(new_user)
        db.session.commit()
        logger.info(f"User registered successfully: {email}")
        return {"message": "User registered successfully."}

    def login_user(self, email: str, password: str) -> Dict[str, Any]:
        logger.debug(f"Login attempt for email: {email}")
        user = User.query.filter_by(email=email.lower(), is_active=True).first()
        if not user:
            logger.warning(f"Login failed: user not found or inactive for email: {email}")
            raise ValueError("Invalid email or password.")

        if not verify_password(password, user.password_hash):
            logger.warning(f"Login failed: incorrect password for email: {email}")
            raise ValueError("Invalid email or password.")

        token = generate_jwt_token(
            user_id=user.id,
            secret=self.jwt_secret,
            algorithm=self.jwt_algorithm,
            expires_delta=timedelta(minutes=self.token_expiration_minutes),
        )
        logger.info(f"User logged in successfully: {email}")
        return {"access_token": token, "token_type": "Bearer", "expires_in": self.token_expiration_minutes * 60}

    def social_login(self, provider_name: str, access_token: str) -> Dict[str, Any]:
        logger.debug(f"Social login attempt via {provider_name}")
        try:
            provider = self.oauth_factory.get_provider(provider_name)
            user_info = provider.get_user_info(access_token)
        except OAuthError as e:
            logger.error(f"OAuth error during social login: {str(e)}")
            raise ValueError("Social login failed due to invalid OAuth credentials.")

        email = user_info.get('email')
        if not email or not validate_email_format(email):
            logger.warning("Social login failed: invalid or missing email from provider")
            raise ValueError("Social login failed: email not provided by OAuth provider.")

        user = User.query.filter_by(email=email.lower()).first()
        if not user:
            # Auto-register user from social login info
            user = User(
                email=email.lower(),
                full_name=user_info.get('name', '').strip(),
                role=UserRole.get_role('passenger'),
                is_active=True,
                created_at=datetime.utcnow(),
                updated_at=datetime.utcnow(),
                password_hash=None,  # No password for social login users
            )
            db.session.add(user)
            db.session.commit()
            logger.info(f"New user auto-registered via social login: {email}")

        token = generate_jwt_token(
            user_id=user.id,
            secret=self.jwt_secret,
            algorithm=self.jwt_algorithm,
            expires_delta=timedelta(minutes=self.token_expiration_minutes),
        )
        logger.info(f"Social login successful for user: {email}")
        return {"access_token": token, "token_type": "Bearer", "expires_in": self.token_expiration_minutes * 60}

    def logout_user(self, token: str) -> Dict[str, Any]:
        logger.debug("Logout attempt")
        if not token:
            logger.warning("Logout failed: no token provided")
            raise ValueError("No token provided for logout.")

        try:
            payload = decode_jwt_token(token, self.jwt_secret, self.jwt_algorithm)
            jti = payload.get('jti')
            if not jti:
                logger.error("Logout failed: token missing jti claim")
                raise ValueError("Invalid token.")
            revoke_token(jti)
            logger.info(f"Token revoked successfully for jti: {jti}")
            return {"message": "Logout successful."}
        except Exception as e:
            logger.error(f"Logout failed: {str(e)}")
            raise ValueError("Invalid or expired token.")

    def get_user_profile(self, user_id: int) -> Dict[str, Any]:
        logger.debug(f"Fetching profile for user_id: {user_id}")
        user = User.query.get(user_id)
        if not user or not user.is_active:
            logger.warning(f"Profile fetch failed: user not found or inactive for user_id: {user_id}")
            raise ValueError("User not found.")

        profile = {
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role.name,
            "created_at": user.created_at.isoformat(),
            "updated_at": user.updated_at.isoformat(),
            "preferences": user.preferences or {},
        }
        logger.info(f"Profile fetched successfully for user_id: {user_id}")
        return profile

    def update_user_profile(self, user_id: int, updates: Dict[str, Any]) -> Dict[str, Any]:
        logger.debug(f"Updating profile for user_id: {user_id} with updates: {updates}")
        user = User.query.get(user_id)
        if not user or not user.is_active:
            logger.warning(f"Profile update failed: user not found or inactive for user_id: {user_id}")
            raise ValueError("User not found.")

        sanitized_updates = sanitize_user_profile_input(updates)
        if 'email' in sanitized_updates:
            new_email = sanitized_updates['email'].lower()
            if new_email != user.email:
                if not validate_email_format(new_email):
                    logger.warning(f"Profile update failed: invalid email format {new_email}")
                    raise ValueError("Invalid email format.")
                if User.query.filter(User.email == new_email, User.id != user_id).first():
                    logger.warning(f"Profile update failed: email already in use {new_email}")
                    raise ValueError("Email already in use.")
                user.email = new_email

        if 'full_name' in sanitized_updates:
            user.full_name = sanitized_updates['full_name'].strip()

        if 'preferences' in sanitized_updates:
            user.preferences = sanitized_updates['preferences']

        user.updated_at = datetime.utcnow()
        db.session.commit()
        logger.info(f"Profile updated successfully for user_id: {user_id}")
        return {"message": "Profile updated successfully."}

    def change_password(self, user_id: int, current_password: str, new_password: str) -> Dict[str, Any]:
        logger.debug(f"Password change attempt for user_id: {user_id}")
        user = User.query.get(user_id)
        if not user or not user.is_active:
            logger.warning(f"Password change failed: user not found or inactive for user_id: {user_id}")
            raise ValueError("User not found.")

        if not verify_password(current_password, user.password_hash):
            logger.warning(f"Password change failed: incorrect current password for user_id: {user_id}")
            raise ValueError("Current password is incorrect.")

        if not validate_password_strength(new_password):
            logger.warning(f"Password change failed: new password does not meet strength requirements for user_id: {user_id}")
            raise ValueError("New password does not meet strength requirements.")

        user.password_hash = hash_password(new_password)
        user.updated_at = datetime.utcnow()
        db.session.commit()
        logger.info(f"Password changed successfully for user_id: {user_id}")
        return {"message": "Password changed successfully."}

    def validate_token(self, token: str) -> Optional[int]:
        logger.debug("Validating JWT token")
        if not token:
            logger.warning("Token validation failed: no token provided")
            return None
        try:
            payload = decode_jwt_token(token, self.jwt_secret, self.jwt_algorithm)
            jti = payload.get('jti')
            if is_token_revoked(jti):
                logger.warning(f"Token validation failed: token revoked jti={jti}")
                return None
            user_id = payload.get('user_id')
            logger.info(f"Token validated successfully for user_id: {user_id}")
            return user_id
        except (BadSignature, SignatureExpired) as e:
            logger.warning(f"Token validation failed: {str(e)}")
            return None


auth_service = AuthService()


@auth_bp.route('/register', methods=['POST'])
def register():
    try:
        data = request.get_json(force=True)
        email = data.get('email', '').strip()
        password = data.get('password', '')
        full_name = data.get('full_name', '').strip()
        role = data.get('role', 'passenger').strip().lower()

        if not email or not password or not full_name:
            return jsonify({"error": "Email, password, and full name are required."}), 400

        result = auth_service.register_user(email, password, full_name, role)
        return jsonify(result), 201
    except ValueError as ve:
        logger.error(f"Registration error: {str(ve)}")
        return jsonify({"error": str(ve)}), 400
    except Exception as e:
        logger.exception("Unexpected error during registration")
        return jsonify({"error": "Internal server error."}), 500


@auth_bp.route('/login', methods=['POST'])
def login():
    try:
        data = request.get_json(force=True)
        email = data.get('email', '').strip()
        password = data.get('password', '')

        if not email or not password:
            return jsonify({"error": "Email and password are required."}), 400

        result = auth_service.login_user(email, password)
        return jsonify(result), 200
    except ValueError as ve:
        logger.error(f"Login error: {str(ve)}")
        return jsonify({"error": str(ve)}), 401
    except Exception as e:
        logger.exception("Unexpected error during login")
        return jsonify({"error": "Internal server error."}), 500


@auth_bp.route('/social-login/<provider_name>', methods=['POST'])
def social_login(provider_name):
    try:
        data = request.get_json(force=True)
        access_token = data.get('access_token', '')

        if not access_token:
            return jsonify({"error": "Access token is required."}), 400

        result = auth_service.social_login(provider_name.lower(), access_token)
        return jsonify(result), 200
    except ValueError as ve:
        logger.error(f"Social login error: {str(ve)}")
        return jsonify({"error": str(ve)}), 401
    except Exception as e:
        logger.exception("Unexpected error during social login")
        return jsonify({"error": "Internal server error."}), 500


@auth_bp.route('/logout', methods=['POST'])
def logout():
    auth_header = request.headers.get('Authorization', '')
    token = None
    if auth_header.startswith('Bearer '):
        token = auth_header[len('Bearer '):]

    try:
        result = auth_service.logout_user(token)
        return jsonify(result), 200
    except ValueError as ve:
        logger.error(f"Logout error: {str(ve)}")
        return jsonify({"error": str(ve)}), 400
    except Exception as e:
        logger.exception("Unexpected error during logout")
        return jsonify({"error": "Internal server error."}), 500


@auth_bp.route('/profile', methods=['GET'])
def get_profile():
    auth_header = request.headers.get('Authorization', '')
    token = None
    if auth_header.startswith('Bearer '):
        token = auth_header[len('Bearer '):]

    user_id = auth_service.validate_token(token)
    if not user_id:
        return jsonify({"error": "Invalid or expired token."}), 401

    try:
        profile = auth_service.get_user_profile(user_id)
        return jsonify(profile), 200
    except ValueError as ve:
        logger.error(f"Profile fetch error: {str(ve)}")
        return jsonify({"error": str(ve)}), 404
    except Exception as e:
        logger.exception("Unexpected error during profile fetch")
        return jsonify({"error": "Internal server error."}), 500


@auth_bp.route('/profile', methods=['PUT'])
def update_profile():
    auth_header = request.headers.get('Authorization', '')
    token = None
    if auth_header.startswith('Bearer '):
        token = auth_header[len('Bearer '):]

    user_id = auth_service.validate_token(token)
    if not user_id:
        return jsonify({"error": "Invalid or expired token."}), 401

    try:
        updates = request.get_json(force=True)
        if not validate_gdpr_compliance(updates):
            logger.warning("Profile update failed: GDPR compliance validation failed")
            return jsonify({"error": "Profile update violates GDPR compliance."}), 400

        result = auth_service.update_user_profile(user_id, updates)
        return jsonify(result), 200
    except ValueError as ve:
        logger.error(f"Profile update error: {str(ve)}")
        return jsonify({"error": str(ve)}), 400
    except Exception as e:
        logger.exception("Unexpected error during profile update")
        return jsonify({"error": "Internal server error."}), 500


@auth_bp.route('/change-password', methods=['POST'])
def change_password():
    auth_header = request.headers.get('Authorization', '')
    token = None
    if auth_header.startswith('Bearer '):
        token = auth_header[len('Bearer '):]

    user_id = auth_service.validate_token(token)
    if not user_id:
        return jsonify({"error": "Invalid or expired token."}), 401

    try:
        data = request.get_json(force=True)
        current_password = data.get('current_password', '')
        new_password = data.get('new_password', '')

        if not current_password or not new_password:
            return jsonify({"error": "Current and new passwords are required."}), 400

        result = auth_service.change_password(user_id, current_password, new_password)
        return jsonify(result), 200
    except ValueError as ve:
        logger.error(f"Password change error: {str(ve)}")
        return jsonify({"error": str(ve)}), 400
    except Exception as e:
        logger.exception("Unexpected error during password change")
        return jsonify({"error": "Internal server error."}), 500