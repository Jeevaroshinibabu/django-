from rest_framework import serializers
from .models import User, Role, UserRole, AuditLog

class CreateUserSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=6)

    class Meta:
        model = User
        fields = ("email", "username", "password")

    def create(self, validated_data):
        pw = validated_data.pop("password")
        user = User(**validated_data)
        user.set_password(pw)  # Django hashes password
        user.save()
        return user

class UserSerializer(serializers.ModelSerializer):
    user_uuid = serializers.UUIDField(source="uuid", read_only=True)
    roles = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = ("user_uuid", "email", "username", "roles", "is_active", "meta_json", "created_at", "updated_at")

    def get_roles(self, obj):
        return [ur.role.name for ur in obj.userrole_set.select_related("role").all()]

class RoleSerializer(serializers.ModelSerializer):
    role_uuid = serializers.UUIDField(source="uuid", read_only=True)
    class Meta:
        model = Role
        fields = ("role_uuid", "name", "scopes")

class AssignRoleSerializer(serializers.Serializer):
    role_uuid = serializers.UUIDField()

    def validate_role_uuid(self, value):
        try:
            return Role.objects.get(uuid=value)
        except Role.DoesNotExist:
            raise serializers.ValidationError("Role not found")

class UserRoleSerializer(serializers.ModelSerializer):
    class Meta:
        model = UserRole
        fields = ("uuid", "user", "role", "assigned_at")

class AuditLogSerializer(serializers.ModelSerializer):
    log_uuid = serializers.UUIDField(source="uuid", read_only=True)

    class Meta:
        model = AuditLog
        fields = ("log_uuid", "actor_uuid", "action", "target_type", "target_uuid", "details_json", "ts")
