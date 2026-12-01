# frozen_string_literal: true

describe 'Archived shared template links' do
  let(:template) { create(:template, shared_link: true, archived_at: Time.current) }

  it 'shows archived wording and a document preview without creating a submission' do
    expect do
      get start_form_path(slug: template.slug)
    end.not_to change(Submission, :count)

    expect(response).to have_http_status(:ok)
    expect(response.body).to include('Form has been archived by', 'id="document_view"')
    expect(response.body).not_to include('Form has been deleted by', '<submission-form')
    expect(response.body).to include('disposition=attachment', 'download=')
  end

  it 'does not show documents for an archived account' do
    template.account.update!(archived_at: Time.current)

    get start_form_path(slug: template.slug)

    expect(response.body).not_to include('id="document_view"')
  end

  it 'does not create a submission when starting an archived template' do
    template

    expect do
      put start_form_path(slug: template.slug), params: { submitter: { email: 'test@example.com' } }
    end.not_to change(Submission, :count)

    expect(response).to redirect_to(start_form_path(template.slug))
  end
end
