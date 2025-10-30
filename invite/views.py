from django.shortcuts import render
from django.urls import reverse, reverse_lazy
from django.forms.formsets import formset_factory, BaseFormSet
from django.http import HttpResponseRedirect, JsonResponse, HttpResponseServerError
from django.contrib.auth import authenticate, login
from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth import logout
from django.contrib.auth.models import User
from django.views.decorators.csrf import csrf_protect

from . import forms
from .models import Invitation, PasswordResetInvitation
from . import settings as app_settings
from .utils import get_cutoff_date
from datetime import date


def reset(request):
    '''Reset django user password.'''
    if request.method == 'POST':
        reset_code = request.GET.get('reset_code')
        form = forms.ResetForm(request.POST)
        if form.is_valid():
            # get invitation object so we can delete it afterwards
            pri = (PasswordResetInvitation
                   .objects
                   .get(activation_code=reset_code))
            # determine user from password reset invitation.
            user = User.objects.get(username=pri.username)
            user.set_password(form.cleaned_data['password'])
            user.save()
            try:
                pri.send_confirm(request=request)
            except Exception:
                return HttpResponseServerError(
                    'Your password has been reset, but we are unable to send a confirmation '
                    'email at this time. Regardless, you may now sign in with your new password.'
                )
            pri.delete()
            user = authenticate(
                username=pri.username,
                password=form.cleaned_data['password'],
            )
            if user is not None:
                return HttpResponseRedirect(app_settings.INVITE_SIGNUP_SUCCESS_URL)
            else:
                return render(
                    request,
                    'invite/contact.html',
                    {
                        'reset_contact':  app_settings.INVITE_CONTACT_EMAIL,
                    }
                )
        else:
            return render(
                request,
                'invite/reset.html',
                {
                    'resetform': form,
                    'reset_code': reset_code,
                }
            )
    elif request.method == 'GET':
        # they come bearing a reset_code
        if 'reset_code' in request.GET.keys():
            try:
                pri = PasswordResetInvitation.objects.get(
                    activation_code=request.GET.get('reset_code'))
            except PasswordResetInvitation.DoesNotExist:
                return render(
                    request,
                    'invite/denied.html'
                )
            # set expiration for activation_code at the end of next day
            if (date.today() - pri.date_invited).days > 1:
                pri.delete()
                return render(
                    request,
                    'invite/denied.html'
                )
            else:
                return render(
                    request,
                    'invite/reset.html',
                    {
                        'reset_code': pri.activation_code,
                        'resetform': forms.ResetForm(),
                    }
                )
        # or an email address
        elif 'email' in request.GET.keys():
            return render(
                request,
                'invite/confirm_reset.html',
                {
                    'email': request.GET.get('email'),
                    'resetform': forms.ResetForm(),
                }
            )
        # otherwise tell em to scram
        else:
            return render(
                request,
                'invite/index.html',
                {
                    'resetform': forms.ResetForm(),
                }
            )


def amnesia(request):
    # iforgot form.
    if request.method == 'POST':
        form = forms.IForgotForm(request.POST)
        if form.is_valid():
            # determine user from email address.
            user = User.objects.filter(email__iexact=form.cleaned_data['email']).first()
            if user.is_active:
                # delete previous activation codes if any, before sending a new one
                PasswordResetInvitation.objects.filter(
                    email__iexact=form.cleaned_data['email']).delete()
                # make password reset invitation from form
                i = PasswordResetInvitation.objects.create(
                    first_name=user.first_name,
                    last_name=user.last_name,
                    username=user.username,
                    email=form.cleaned_data['email'],
                )
                # send the email reset link
                try:
                    i.send(request=request)
                except Exception:
                    return HttpResponseServerError(
                        'We\'re having trouble sending the email with your password reset '
                        'instructions, please try again later.'
                    )
                i.save()
                redirect = '{0}?email={1}'.format(
                    reverse('invite:reset'),
                    form.cleaned_data['email'])
                return HttpResponseRedirect(redirect)
            else:
                return render(
                    request,
                    'invite/contact.html',
                    {
                        'reset_contact':  app_settings.INVITE_CONTACT_EMAIL,
                    }
                )
        else:
            return render(
                request,
                'invite/amnesia.html',
                {'iforgotform': form}
            )
    else:
        return render(
            request,
            'invite/amnesia.html',
            {'iforgotform': forms.IForgotForm()}
        )


@csrf_protect
def log_out_user(request):
    logout(request)
    # redirect on logout to root
    return HttpResponseRedirect(app_settings.INVITE_LOGOUT_REDIRECT_URL)


@csrf_protect
def log_in_user(request):
    if request.method == 'POST':
        form = forms.LoginForm(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            password = form.cleaned_data['password']
            user = authenticate(username=username, password=password)
            if user is not None:
                if user.is_active:
                    login(request, user)
                    # Redirect to next page.
                    return HttpResponseRedirect(reverse('invite:index'))
    else:
        form = forms.LoginForm()
    return render(
        request,
        'invite/login.html',
        {
            'login_form': form,
        }
    )


@login_required(redirect_field_name=None,
                login_url=reverse_lazy('invite:login'))
def index(request):
    invites = Invitation.objects.all().order_by('-date_invited')
    cutoff_date = get_cutoff_date(app_settings.INVITE_OPEN_INVITE_CUTOFF)
    if cutoff_date is not None:
        # Remove all invitations that took place before that date.
        invites = invites.filter(date_invited__gte=cutoff_date)

    users = User.objects.all().order_by('date_joined')
    cutoff_date = get_cutoff_date(app_settings.INVITE_REGISTRATION_CUTOFF)
    if cutoff_date is not None:
        # Remove all registrations that took place before that date.
        users = users.filter(date_joined__gte=cutoff_date)

    return render(
        request,
        'invite/index.html',
        {
            'invites': invites,
            'users': users,
            'show_emails': app_settings.INVITE_SHOW_EMAILS,
        }
    )


@login_required(redirect_field_name=None,
                login_url=reverse_lazy('invite:login'))
def resend(request, code):
    # if we can't get an object with the code provided, deny them
    try:
        i = Invitation.objects.get(activation_code=code)
    except Invitation.DoesNotExist:
        return render(
            request,
            'invite/denied.html'
        )
    try:
        i.send(request=request)
    except Exception:
        return HttpResponseServerError(
            'We\'re having trouble resending the invitation email, please try again later.'
        )
    resent_user = '%s %s' % (i.first_name, i.last_name)

    invites = Invitation.objects.all().order_by('-date_invited')
    cutoff_date = get_cutoff_date(app_settings.INVITE_OPEN_INVITE_CUTOFF)
    if cutoff_date is not None:
        # Remove all invitations that took place before that date.
        invites = invites.filter(date_invited__gte=cutoff_date)

    users = User.objects.all().order_by('date_joined')
    cutoff_date = get_cutoff_date(app_settings.INVITE_REGISTRATION_CUTOFF)
    if cutoff_date is not None:
        # Remove all registrations that took place before that date.
        users = users.filter(date_joined__gte=cutoff_date)

    return render(
        request,
        'invite/index.html',
        {
            'invites': invites,
            'resent_user': resent_user,
            'users': users,
            'show_emails': app_settings.INVITE_SHOW_EMAILS,
        }
    )


@login_required(redirect_field_name=None,
                login_url=reverse_lazy('invite:login'))
def revoke(request, code):
    # if we can't get an object with the code provided, deny them
    try:
        i = Invitation.objects.get(activation_code=code)
    except Invitation.DoesNotExist:
        return render(
            request,
            'invite/denied.html'
        )
    i.delete()
    return index(request)


@login_required(redirect_field_name=None,
                login_url=reverse_lazy('invite:login'))
def invite(request):
    InviteItemFormSet = formset_factory(
        forms.InviteItemForm,
        formset=BaseFormSet,
    )
    if request.method == 'POST':
        # Create a formset from the submitted data
        invite_item_formset = InviteItemFormSet(request.POST, request.FILES)
        if invite_item_formset.is_valid():
            for form in invite_item_formset.forms:
                try:
                    # make invite for each form
                    i = Invitation.objects.create(
                        first_name=form.cleaned_data['first_name'],
                        last_name=form.cleaned_data['last_name'],
                        username=form.cleaned_data['username'],
                        email=form.cleaned_data['email'],
                        is_super_user=form.cleaned_data['is_super_user'],
                    )
                except KeyError:
                    # except KeyError due to possible incorrect form count
                    # due to user refreshing and re-submitting forms
                    continue
                i.custom_msg = (
                    invite_item_formset
                    .forms[0]
                    .cleaned_data['greeting']
                )
                # set m2m relationships from initial object creation
                permissions = (
                    invite_item_formset
                    .forms[0]
                    .cleaned_data['permissions']
                )
                groups = (
                    invite_item_formset
                    .forms[0]
                    .cleaned_data['groups']
                )

                for permission in permissions:
                    i.permissions.add(permission)
                for group in groups:
                    i.groups.add(group)
                # send the email invitation
                try:
                    i.send(request=request)
                except Exception:
                    return HttpResponseServerError(
                        'We\'re having trouble sending invitation emails, please try again later.'
                    )
                i.save()
            return HttpResponseRedirect(reverse('invite:index'))
    else:
        invite_item_formset = InviteItemFormSet()
    return render(
        request,
        'invite/invite.html',
        {
            'invite_item_formset': invite_item_formset,
        }
    )


@login_required(redirect_field_name=None,
                login_url=reverse_lazy('invite:login'))
def about(request):
    return render(
        request,
        'invite/about.html'
    )


@csrf_protect
@csrf_protect
def signup(request):
    """Handle user signup through invitation codes."""
    if request.method == 'POST':
        activation_code = request.GET.get('activation_code')
        form = forms.SignupForm(request.POST)
        if form.is_valid():
            try:
                # Get invitation object
                invitation = Invitation.objects.get(activation_code=activation_code)
            except Invitation.DoesNotExist:
                return render(request, 'invite/denied.html')
            
            # Create new user
            user = User.objects.create_user(
                username=invitation.username,
                email=invitation.email,
                password=form.cleaned_data['password'],
                first_name=invitation.first_name,
                last_name=invitation.last_name,
                is_superuser=invitation.is_super_user,
            )
            
            # Set user permissions and groups from invitation
            for permission in invitation.permissions.all():
                user.user_permissions.add(permission)
            for group in invitation.groups.all():
                user.groups.add(group)
            
            # Clean up - delete the invitation
            invitation.delete()
            
            # Authenticate and login the new user
            user = authenticate(
                username=invitation.username,
                password=form.cleaned_data['password']
            )
            if user is not None:
                login(request, user)
                return HttpResponseRedirect(app_settings.INVITE_SIGNUP_SUCCESS_URL)
            else:
                return render(request, 'invite/contact.html', {
                    'reset_contact': app_settings.INVITE_CONTACT_EMAIL,
                })
        else:
            return render(request, 'invite/signup.html', {
                'signupform': form,
                'activation_code': activation_code,
            })
    
    elif request.method == 'GET':
        if 'activation_code' in request.GET:
            try:
                invitation = Invitation.objects.get(
                    activation_code=request.GET.get('activation_code')
                )
            except Invitation.DoesNotExist:
                return render(request, 'invite/denied.html')
            
            # Check if invitation has expired (similar to reset function)
            cutoff_date = get_cutoff_date(app_settings.INVITE_OPEN_INVITE_CUTOFF)
            if cutoff_date is not None and invitation.date_invited < cutoff_date:
                invitation.delete()
                return render(request, 'invite/denied.html')
            
            return render(request, 'invite/signup.html', {
                'signupform': forms.SignupForm(),
                'activation_code': invitation.activation_code,
                'invitation': invitation,
            })
        else:
            return render(request, 'invite/denied.html')


@permission_required('invite.add_invitation', raise_exception=True)
def check(request):
    """Check to see if username or email address is taken by a user."""
    if request.GET.get('username', None):
        try:
            User.objects.get(username__iexact=request.GET['username'].strip())
            result = True
        except User.DoesNotExist:
            result = False
    elif request.GET.get('email', None):
        try:
            User.objects.get(email__iexact=request.GET['email'].strip())
            result = True
        except User.DoesNotExist:
            result = False
    else:
        result = False
    return JsonResponse({'taken': result})
