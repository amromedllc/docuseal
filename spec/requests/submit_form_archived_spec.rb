# frozen_string_literal: true

describe 'Archived signing forms' do
  let(:submission) { create(:submission, :with_submitters, archived_at: Time.current) }
  let(:submitter) { submission.submitters.first }

  it 'opens an archived submission for viewing' do
    get submit_form_path(slug: submitter.slug)

    expect(response).to have_http_status(:ok)
    expect(response.body).to include('Form has been archived by', 'id="document_view"')
    expect(response.body).not_to include('Form has been deleted by', '<submission-form')
    expect(response.body).to include('disposition=attachment', 'download=')
    expect(response.headers['Content-Security-Policy']).to include("frame-ancestors 'self' https://app.progressly.io")
  end

  it 'opens a form whose template is archived for viewing' do
    submission.update!(archived_at: nil)
    submission.template.update!(archived_at: Time.current)

    get submit_form_path(slug: submitter.slug)

    expect(response).to have_http_status(:ok)
    expect(response.body).to include('id="document_view"')
  end

  it 'does not accept changes to an archived submission' do
    patch submit_form_path(slug: submitter.slug), params: { values: {} }, as: :json

    expect(response).to have_http_status(:unprocessable_content)
    expect(response.parsed_body['error']).to eq(I18n.t('form_has_been_archived'))
  end

  it 'requires email verification before showing archived documents' do
    submitter.update!(preferences: { 'require_email_2fa' => true })

    get submit_form_path(slug: submitter.slug)

    expect(response).to have_http_status(:ok)
    expect(response.body).not_to include('id="document_view"')
  end

  it 'does not show documents for an archived account' do
    submission.account.update!(archived_at: Time.current)

    get submit_form_path(slug: submitter.slug)

    expect(response).to have_http_status(:ok)
    expect(response.body).not_to include('id="document_view"')
  end
end
