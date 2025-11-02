from django.urls import path
from .views import (
    LoginView, ValidateTokenView, CreateUserView,
    ListRolesView, CreateRoleView, AssignRoleView, AuditLogListView
)

urlpatterns = [
    path('auth/login', LoginView.as_view(), name='login'),
    path('auth/validate', ValidateTokenView.as_view(), name='validate'),
    path('users', CreateUserView.as_view(), name='create-user'),
    path('roles', ListRolesView.as_view(), name='list-roles'),
    path('roles/create/', CreateRoleView.as_view(), name='create-role'),
    path('users/<uuid:user>/roles', AssignRoleView.as_view(), name='assign-role'),
    path('audit-logs', AuditLogListView.as_view(), name='audit-logs'),
]
