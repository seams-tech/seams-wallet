import { KONBINI_STORES, type CustomerField } from '../shared/methods';
import type { FrameTexts } from './texts';
import { el } from './view';

const INPUT_TYPES: Readonly<Partial<Record<CustomerField, string>>> = {
  email: 'email',
  phone: 'tel',
};
const AUTOCOMPLETE: Readonly<Partial<Record<CustomerField, AutoFill>>> = {
  email: 'email',
  full_name: 'name',
  family_name: 'family-name',
  given_name: 'given-name',
  phone: 'tel',
};
const FORMS: Readonly<Partial<Record<CustomerField, RegExp>>> = {
  email: /^[^@\s]+@[^@\s]+$/,
  phone: /^[+0-9][0-9 ()-]{5,}$/,
};

export type Details = { [K in CustomerField]?: string };

export type DetailFields = {
  readonly elements: readonly HTMLElement[];
  /** Puts the values into `details` when each one is valid. Else it shows what is wrong. */
  accept(): boolean;
};

/** True for a value that the customer already gave and that has the form of its field. */
export function isValidDetail(field: CustomerField, value: string | undefined): boolean {
  const text = value?.trim() ?? '';
  return text !== '' && (FORMS[field]?.test(text) ?? true);
}

/** The inputs of the details that a method needs, with the values that the customer gave. */
export function detailFields(
  fields: readonly CustomerField[],
  details: Details,
  texts: FrameTexts,
  formId: string,
): DetailFields {
  const rows = fields.map((field) => {
    const errorId = `co-error-${field}`;
    const common = { name: field, attrs: { form: formId, 'aria-describedby': errorId } };
    const input =
      field === 'konbini_store'
        ? el(
            'select',
            common,
            el('option', { value: '', textContent: '' }),
            ...KONBINI_STORES.map((store) =>
              el('option', { value: store, textContent: texts.stores[store] }),
            ),
          )
        : el('input', {
            ...common,
            type: INPUT_TYPES[field] ?? 'text',
            autocomplete: AUTOCOMPLETE[field] ?? 'off',
          });
    input.required = true;
    input.value = details[field] ?? '';
    const error = el('p', { className: 'co-field-error', id: errorId });
    const row = el(
      'div',
      { className: 'co-field' },
      el('label', { textContent: texts.fields[field], htmlFor: `co-field-${field}` }),
      input,
      error,
    );
    input.id = `co-field-${field}`;
    const check = (): boolean => {
      const valid = isValidDetail(field, input.value);
      error.textContent = valid ? '' : texts.errorField(texts.fields[field]);
      input.setAttribute('aria-invalid', String(!valid));
      return valid;
    };
    // At each key, and not when the field loses the focus: the click that takes the focus would
    // miss a button that moves.
    input.oninput = () => {
      if (error.textContent) check();
    };
    return { field, input, row, check };
  });
  return {
    elements: rows.map(({ row }) => row),
    accept() {
      const wrong = rows.filter(({ check }) => !check());
      if (wrong[0]) {
        wrong[0].input.focus();
        return false;
      }
      for (const { field, input } of rows) details[field] = input.value.trim();
      return true;
    },
  };
}
