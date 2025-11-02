from django.conf import settings
from django.shortcuts import get_object_or_404
from rest_framework import generics, permissions, status
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.backends import TokenBackend
from rest_framework.permissions import IsAuthenticated
from .models import User, Role, UserRole, AuditLog
from .serializers import (
    CreateUserSerializer, UserSerializer,
    RoleSerializer, AssignRoleSerializer,
    UserRoleSerializer, AuditLogSerializer
)

# 1) LOGIN -> issues access + refresh tokens
class LoginView(APIView):
    permission_classes = (permissions.AllowAny,)

    def post(self, request):
        email = request.data.get("email")
        password = request.data.get("password")
        if not email or not password:
            return Response({"detail": "email and password required"}, status=status.HTTP_400_BAD_REQUEST)

        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            return Response({"detail": "invalid credentials"}, status=status.HTTP_401_UNAUTHORIZED)

        if not user.check_password(password):
            return Response({"detail": "invalid credentials"}, status=status.HTTP_401_UNAUTHORIZED)
        if not user.is_active:
            return Response({"detail": "account inactive"}, status=status.HTTP_403_FORBIDDEN)

        refresh = RefreshToken.for_user(user)
        access = str(refresh.access_token)

        # include basic audit log
        AuditLog.objects.create(actor_uuid=str(user.uuid), action="login", target_type="user", target_uuid=str(user.uuid), details_json={"ip": request.META.get("REMOTE_ADDR")})

        return Response({
            "access_token": access,
            "refresh_token": str(refresh),
            "expires_in": int(settings.SIMPLE_JWT["ACCESS_TOKEN_LIFETIME"].total_seconds())
        })

# 2) VALIDATE TOKEN -> decode token string and return payload info
class ValidateTokenView(APIView):
    permission_classes = (permissions.AllowAny,)

    def post(self, request):
        token = request.data.get("token")
        if not token:
            return Response({"valid": False, "detail": "token missing"}, status=status.HTTP_400_BAD_REQUEST)
        try:
            tb = TokenBackend(algorithm=settings.SIMPLE_JWT.get("ALGORITHM", "HS256"))
            payload = tb.decode(token, verify=True)
            return Response({
                "valid": True,
                "user_uuid": payload.get("user_uuid"),
                "roles": payload.get("roles", []),
                "exp": payload.get("exp")
            })
        except Exception as e:
            return Response({"valid": False, "detail": str(e)}, status=status.HTTP_401_UNAUTHORIZED)

# 3) CREATE USER
class CreateUserView(generics.CreateAPIView):
    serializer_class = CreateUserSerializer
    permission_classes = (permissions.AllowAny,)

    def perform_create(self, serializer):
        user = serializer.save()
        AuditLog.objects.create(actor_uuid=None, action="create_user", target_type="user", target_uuid=str(user.uuid), details_json={"email": user.email})

# 4) FETCH USER BY UUID
class FetchUserView(generics.RetrieveAPIView):
    serializer_class = UserSerializer
    permission_classes = (permissions.IsAuthenticated,)
    lookup_field = "uuid"
    queryset = User.objects.all()

# 5 & 6) LIST & CREATE ROLES
class RoleListView(generics.ListAPIView):
    serializer_class = RoleSerializer
    permission_classes = (permissions.IsAuthenticated,)
    queryset = Role.objects.all()

class RoleCreateView(generics.CreateAPIView):
    serializer_class = RoleSerializer
    permission_classes = (permissions.IsAuthenticated,)

    def perform_create(self, serializer):
        role = serializer.save()
        AuditLog.objects.create(actor_uuid=str(self.request.user.uuid), action="create_role", target_type="role", target_uuid=str(role.uuid))

# 7) ASSIGN ROLE TO USER
class AssignRoleView(APIView):
    permission_classes = (permissions.IsAuthenticated,)

    def post(self, request, user):
        ser = AssignRoleSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        role = ser.validated_data["role_uuid"]
        user_obj = get_object_or_404(User, uuid=user)
        ur, created = UserRole.objects.get_or_create(user=user_obj, role=role)
        AuditLog.objects.create(actor_uuid=str(request.user.uuid), action="assign_role", target_type="user", target_uuid=str(user_obj.uuid), details_json={"role_uuid": str(role.uuid)})
        return Response({
            "user_uuid": str(user_obj.uuid),
            "role_uuid": str(role.uuid),
            "assigned_at": ur.assigned_at
        })

# 8) AUDIT LOGS (with query filters)
class AuditLogListView(generics.ListAPIView):
    serializer_class = AuditLogSerializer
    permission_classes = (permissions.IsAuthenticated,)

    def get_queryset(self):
        qs = AuditLog.objects.all().order_by("-ts")
        actor = self.request.query_params.get("actor_uuid")
        action = self.request.query_params.get("action")
        target_type = self.request.query_params.get("target_type")
        if actor:
            qs = qs.filter(actor_uuid=actor)
        if action:
            qs = qs.filter(action=action)
        if target_type:
            qs = qs.filter(target_type=target_type)
        return qs
    

from rest_framework.views import APIView
from rest_framework.response import Response

class ListRolesView(APIView):
    def get(self, request):
        # Example: Return a sample list of roles
        roles = ["Admin", "Faculty", "Student"]
        return Response({"roles": roles})
class CreateRoleView(APIView):
    def post(self, request):
        return Response({"message": "Role created successfully!"})
