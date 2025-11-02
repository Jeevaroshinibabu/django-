from django.contrib import admin
from .models import User, Role, UserRole, AuditLog

@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    list_display = ('email', 'username', 'is_active', 'created_at')

admin.site.register(Role)
admin.site.register(UserRole)
admin.site.register(AuditLog)
